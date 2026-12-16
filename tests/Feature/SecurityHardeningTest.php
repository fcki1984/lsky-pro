<?php

namespace Tests\Feature;

use App\Enums\ConfigKey;
use App\Enums\GroupConfigKey;
use App\Enums\ImagePermission;
use App\Enums\UserStatus;
use App\Models\Config;
use App\Models\Group;
use App\Models\Image;
use App\Models\Strategy;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Hash;
use Tests\TestCase;

class SecurityHardeningTest extends TestCase
{
    use RefreshDatabase;

    private string $testStorageDir;

    protected function setUp(): void
    {
        parent::setUp();

        $this->testStorageDir = storage_path('framework/testing/uploads_'.uniqid());
        if (! is_dir($this->testStorageDir)) {
            mkdir($this->testStorageDir, 0755, true);
        }

        // Point default local strategy to isolated test directory.
        $strategy = Strategy::query()->first();
        if ($strategy) {
            $configs = $strategy->configs;
            $configs['root'] = $this->testStorageDir;
            $strategy->configs = $configs;
            $strategy->saveQuietly();
        }
    }

    protected function tearDown(): void
    {
        if (isset($this->testStorageDir) && is_dir($this->testStorageDir)) {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($this->testStorageDir, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($iterator as $item) {
                $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
            }
            @rmdir($this->testStorageDir);
        }

        parent::tearDown();
    }

    public function test_svg_upload_is_sanitized_and_output_has_sandbox_csp(): void
    {
        $group = Group::query()->first();
        $configs = $group->configs;
        $configs[GroupConfigKey::IsEnableOriginalProtection] = true;
        $group->configs = $configs;
        $group->save();

        $user = User::factory()->create([
            'group_id' => $group->id,
            'status' => UserStatus::Normal,
            'email_verified_at' => now(),
        ]);

        $dirtySvg = '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" onload="alert(1)"><script>alert(2)</script><circle cx="32" cy="32" r="20" fill="#123456"/></svg>';
        $file = UploadedFile::fake()->createWithContent('icon.svg', $dirtySvg);

        $response = $this->actingAs($user)->post('/upload', ['file' => $file]);
        $response->assertOk()->assertJsonPath('status', true);

        /** @var Image $image */
        $image = Image::query()->latest('id')->first();
        $this->assertNotNull($image);
        $this->assertSame('svg', $image->extension);
        $this->assertSame(64, $image->width);
        $this->assertSame(64, $image->height);

        $storedContent = $image->filesystem()->read($image->pathname);
        $this->assertStringNotContainsString('<script', strtolower($storedContent));
        $this->assertStringNotContainsString('onload', strtolower($storedContent));
        $this->assertStringContainsString('<circle', $storedContent);

        $thumbPath = public_path($image->getThumbnailPathname());
        $this->assertFileExists($thumbPath);
        $thumbContent = file_get_contents($thumbPath);
        $this->assertStringNotContainsString('<script', strtolower($thumbContent));
        @unlink($thumbPath);

        // Original protection output must include nosniff and sandbox CSP for SVG.
        $outputResponse = $this->get("/{$image->key}.svg");
        $outputResponse->assertOk();
        $this->assertSame('image/svg+xml', $outputResponse->headers->get('Content-Type'));
        $this->assertSame('nosniff', $outputResponse->headers->get('X-Content-Type-Options'));
        $this->assertStringContainsString('sandbox', (string) $outputResponse->headers->get('Content-Security-Policy'));

        // Non-GET/HEAD method must not be accepted on image route.
        $this->post("/{$image->key}.svg")->assertStatus(405);
    }

    public function test_spoofed_extension_uploads_are_rejected(): void
    {
        $user = User::factory()->create([
            'group_id' => Group::query()->first()->id,
            'status' => UserStatus::Normal,
            'email_verified_at' => now(),
        ]);

        foreach (['fake.jpg', 'fake.png', 'fake.ico', 'fake.psd', 'fake.svg'] as $name) {
            $file = UploadedFile::fake()->createWithContent($name, '<html><body><script>alert(1)</script></body></html>');
            $response = $this->actingAs($user)->post('/upload', ['file' => $file]);
            $response->assertOk()->assertJsonPath('status', false);
        }

        $this->assertSame(0, Image::query()->count());
    }

    public function test_user_image_keyword_search_cannot_leak_other_users_images(): void
    {
        $group = Group::query()->first();
        $strategy = Strategy::query()->first();

        $victim = User::factory()->create(['group_id' => $group->id]);
        $attacker = User::factory()->create(['group_id' => $group->id]);

        $image = new Image([
            'path' => '2026/12',
            'name' => 'secret.png',
            'origin_name' => 'orig.png',
            'alias_name' => 'top-secret-alias',
            'size' => 10,
            'mimetype' => 'image/png',
            'extension' => 'png',
            'md5' => md5('a'),
            'sha1' => sha1('a'),
            'width' => 100,
            'height' => 100,
            'permission' => ImagePermission::Private,
            'is_unhealthy' => false,
            'uploaded_ip' => '127.0.0.1',
        ]);
        $image->user_id = $victim->id;
        $image->group_id = $group->id;
        $image->strategy_id = $strategy->id;
        $image->save();

        $response = $this->actingAs($attacker)->getJson('/user/images?keyword=top-secret-alias');
        $response->assertOk()
            ->assertJsonPath('status', true)
            ->assertJsonCount(0, 'data.images.data');
    }

    public function test_disabled_user_cannot_issue_api_token(): void
    {
        $disabledUser = User::factory()->create([
            'group_id' => Group::query()->first()->id,
            'password' => Hash::make('SecretPass123!'),
            'status' => UserStatus::Frozen,
        ]);

        $response = $this->postJson('/api/v1/tokens', [
            'email' => $disabledUser->email,
            'password' => 'SecretPass123!',
        ]);

        $response->assertOk()->assertJsonPath('status', false);
        $this->assertSame(0, $disabledUser->tokens()->count());
    }

    public function test_remote_upgrade_is_disabled_and_admin_settings_enforce_allowlist(): void
    {
        $admin = User::factory()->create([
            'group_id' => Group::query()->first()->id,
            'is_adminer' => true,
            'status' => UserStatus::Normal,
        ]);

        $this->actingAs($admin)
            ->getJson('/admin/settings/check-update')
            ->assertOk()
            ->assertJsonPath('data.is_update', false);

        $this->actingAs($admin)
            ->postJson('/admin/settings/upgrade')
            ->assertStatus(403)
            ->assertJsonPath('status', false);

        $originalVersion = Config::query()->where('name', ConfigKey::AppVersion)->value('value');

        $this->actingAs($admin)
            ->putJson('/admin/settings/save', [
                ConfigKey::AppName => 'My Secure Lsky',
                ConfigKey::AppVersion => 'hacked-version',
            ])
            ->assertOk()
            ->assertJsonPath('status', true);

        $this->assertSame('My Secure Lsky', Config::query()->where('name', ConfigKey::AppName)->value('value'));
        $this->assertSame($originalVersion, Config::query()->where('name', ConfigKey::AppVersion)->value('value'));
    }

    public function test_untrusted_proxy_cannot_spoof_client_ip(): void
    {
        config(['app.trusted_proxies' => '127.0.0.1,::1']);

        $request = \Illuminate\Http\Request::create('/', 'GET', [], [], [], [
            'REMOTE_ADDR' => '203.0.113.10',
            'HTTP_X_FORWARDED_FOR' => '1.2.3.4',
        ]);

        $middleware = new \App\Http\Middleware\TrustProxies();
        $resolvedIp = null;
        $middleware->handle($request, function ($req) use (&$resolvedIp) {
            $resolvedIp = $req->ip();
            return response('ok');
        });

        $this->assertSame('203.0.113.10', $resolvedIp);
    }

    public function test_raster_image_upload_compresses_generates_thumbnail_and_cleans_temp_files(): void
    {
        $group = Group::query()->first();
        $configs = $group->configs;
        $configs[GroupConfigKey::ImageSaveQuality] = 80;
        $configs[GroupConfigKey::ImageSaveFormat] = 'webp';
        $configs[GroupConfigKey::IsEnableOriginalProtection] = true;
        $group->configs = $configs;
        $group->save();

        $user = User::factory()->create([
            'group_id' => $group->id,
            'status' => UserStatus::Normal,
            'email_verified_at' => now(),
        ]);

        $file = UploadedFile::fake()->image('photo.png', 600, 400);
        $response = $this->actingAs($user)->post('/upload', ['file' => $file]);
        $response->assertOk()->assertJsonPath('status', true);

        /** @var Image $image */
        $image = Image::query()->latest('id')->first();
        $this->assertNotNull($image);
        $this->assertSame('webp', $image->extension);
        $this->assertSame(600, $image->width);
        $this->assertSame(400, $image->height);

        $thumbPath = public_path($image->getThumbnailPathname());
        try {
            $this->assertFileExists($thumbPath);
            $thumbSize = getimagesize($thumbPath);
            $this->assertNotFalse($thumbSize);
            $this->assertLessThanOrEqual(400, $thumbSize[0]);
        } finally {
            @unlink($thumbPath);
        }

        // No leftover temp files in storage/app/temp.
        $tempDir = storage_path('app/temp');
        $leftovers = is_dir($tempDir) ? array_diff(scandir($tempDir) ?: [], ['.', '..']) : [];
        $this->assertEmpty($leftovers);

        $output = $this->get("/{$image->key}.webp");
        $output->assertOk();
        $this->assertSame('image/webp', $output->headers->get('Content-Type'));
        $this->assertSame('nosniff', $output->headers->get('X-Content-Type-Options'));
    }

    public function test_api_v1_sanctum_token_upload_list_and_delete_flow(): void
    {
        $user = User::factory()->create([
            'group_id' => Group::query()->first()->id,
            'password' => Hash::make('StrongPass123!'),
            'status' => UserStatus::Normal,
            'email_verified_at' => now(),
        ]);

        $tokenResponse = $this->postJson('/api/v1/tokens', [
            'email' => $user->email,
            'password' => 'StrongPass123!',
        ]);
        $tokenResponse->assertOk()->assertJsonPath('status', true);
        $token = $tokenResponse->json('data.token');
        $this->assertNotEmpty($token);

        $upload = $this->withHeader('Authorization', 'Bearer '.$token)
            ->post('/api/v1/upload', ['file' => UploadedFile::fake()->image('api.jpg', 200, 200)]);
        $upload->assertOk()->assertJsonPath('status', true);
        $key = $upload->json('data.key');
        $this->assertNotEmpty($key);

        $this->withHeader('Authorization', 'Bearer '.$token)
            ->getJson('/api/v1/images')
            ->assertOk()
            ->assertJsonPath('status', true)
            ->assertJsonCount(1, 'data.data');

        $this->withHeader('Authorization', 'Bearer '.$token)
            ->deleteJson("/api/v1/images/{$key}")
            ->assertOk()
            ->assertJsonPath('status', true);

        $this->assertSame(0, Image::query()->count());
    }

    public function test_core_user_and_admin_pages_render_on_laravel_13(): void
    {
        $group = Group::query()->first();
        $admin = User::factory()->create([
            'group_id' => $group->id,
            'is_adminer' => true,
            'status' => UserStatus::Normal,
            'email_verified_at' => now(),
        ]);

        \Illuminate\Support\Facades\View::share([
            '_group' => $group,
            '_is_notice' => '',
        ]);

        $paths = [
            '/dashboard',
            '/upload',
            '/images',
            '/settings',
            '/admin/console',
            '/admin/users',
            '/admin/images',
            '/admin/groups',
            '/admin/strategies',
            '/admin/settings',
        ];

        foreach ($paths as $path) {
            $this->actingAs($admin)->get($path)->assertOk();
        }
    }

    public function test_admin_group_update_allows_empty_watermark_when_disabled_and_blocks_traversal(): void
    {
        $group = Group::query()->first();
        $admin = User::factory()->create([
            'group_id' => $group->id,
            'is_adminer' => true,
            'status' => UserStatus::Normal,
        ]);

        $configs = $group->configs->toArray();
        $configs[GroupConfigKey::IsEnableWatermark] = false;
        $configs[GroupConfigKey::WatermarkConfigs]['drivers']['font']['font'] = '';
        $configs[GroupConfigKey::WatermarkConfigs]['drivers']['image']['image'] = '';

        $this->actingAs($admin)
            ->putJson("/admin/groups/{$group->id}", [
                'name' => $group->name,
                'is_default' => $group->is_default,
                'is_guest' => $group->is_guest,
                'configs' => $configs,
            ])
            ->assertOk()
            ->assertJsonPath('status', true);

        // Path traversal in watermark font must still be rejected.
        $configs[GroupConfigKey::IsEnableWatermark] = true;
        $configs[GroupConfigKey::WatermarkConfigs]['driver'] = 'font';
        $configs[GroupConfigKey::WatermarkConfigs]['drivers']['font']['font'] = '../../.env';

        $this->actingAs($admin)
            ->putJson("/admin/groups/{$group->id}", [
                'name' => $group->name,
                'is_default' => $group->is_default,
                'is_guest' => $group->is_guest,
                'configs' => $configs,
            ])
            ->assertOk()
            ->assertJsonPath('status', false);

        // Out-of-range image_save_quality must be rejected as integer range, not string length.
        $configs[GroupConfigKey::IsEnableWatermark] = false;
        $configs[GroupConfigKey::WatermarkConfigs]['drivers']['font']['font'] = '';
        $configs[GroupConfigKey::ImageSaveQuality] = 999;

        $this->actingAs($admin)
            ->putJson("/admin/groups/{$group->id}", [
                'name' => $group->name,
                'is_default' => $group->is_default,
                'is_guest' => $group->is_guest,
                'configs' => $configs,
            ])
            ->assertOk()
            ->assertJsonPath('status', false);
    }

    public function test_album_search_isolation_api_delete_cleanup_and_movement_edge_cases(): void
    {
        $group = Group::query()->first();
        $strategy = Strategy::query()->first();

        $victim = User::factory()->create(['group_id' => $group->id, 'status' => UserStatus::Normal]);
        $attacker = User::factory()->create(['group_id' => $group->id, 'status' => UserStatus::Normal]);

        $album = $victim->albums()->create([
            'name' => 'VictimAlbum',
            'intro' => 'top-secret-album-intro',
        ]);
        $victim->album_num = 1;
        $victim->save();

        // Attacker searching albums via API must not see victim's album via ungrouped orWhere.
        $attackerToken = $attacker->createToken('test')->plainTextToken;
        $this->withHeader('Authorization', 'Bearer '.$attackerToken)
            ->getJson('/api/v1/albums?keyword=top-secret-album-intro')
            ->assertOk()
            ->assertJsonCount(0, 'data.data');

        // Clearing album intro via web endpoint must work.
        $this->actingAs($victim)
            ->putJson("/user/albums/{$album->id}", [
                'name' => 'VictimAlbum',
                'intro' => '',
            ])
            ->assertOk()
            ->assertJsonPath('status', true);
        $this->assertSame('', $album->fresh()->intro);

        // Moving images with nonexistent origin album_id must not crash on null.
        $this->actingAs($victim)
            ->putJson('/user/images/movement', [
                'id' => 0,
                'album_id' => 999999,
                'selected' => [],
            ])
            ->assertOk()
            ->assertJsonPath('status', true);

        // API album delete must detach images and update user album_num.
        $image = new Image([
            'path' => '2026/12',
            'name' => 'in-album.png',
            'origin_name' => 'in-album.png',
            'size' => 10,
            'mimetype' => 'image/png',
            'extension' => 'png',
            'md5' => md5('album-img'),
            'sha1' => sha1('album-img'),
            'width' => 100,
            'height' => 100,
            'permission' => ImagePermission::Private,
            'is_unhealthy' => false,
            'uploaded_ip' => '127.0.0.1',
        ]);
        $image->user_id = $victim->id;
        $image->album_id = $album->id;
        $image->group_id = $group->id;
        $image->strategy_id = $strategy->id;
        $image->save();

        $victimToken = $victim->createToken('victim')->plainTextToken;
        $this->withHeader('Authorization', 'Bearer '.$victimToken)
            ->deleteJson("/api/v1/albums/{$album->id}")
            ->assertOk()
            ->assertJsonPath('status', true);

        $this->assertNull($image->fresh()->album_id);
        $this->assertSame(0, $victim->fresh()->album_num);
    }
}
