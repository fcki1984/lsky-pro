<?php

namespace App\Services;

use AlibabaCloud\Client\AlibabaCloud;
use AlibabaCloud\Green\Green;
use App\Enums\ConfigKey;
use App\Enums\GroupConfigKey;
use App\Enums\ImagePermission;
use App\Enums\Scan\AliyunOption;
use App\Enums\Scan\NsfwJsOption;
use App\Enums\Scan\TencentOption;
use App\Enums\Strategy\CosOption;
use App\Enums\Strategy\FtpOption;
use App\Enums\Strategy\KodoOption;
use App\Enums\Strategy\LocalOption;
use App\Enums\Strategy\MinioOption;
use App\Enums\Strategy\OssOption;
use App\Enums\Strategy\S3Option;
use App\Enums\Strategy\SftpOption;
use App\Enums\Strategy\UssOption;
use App\Enums\Strategy\WebDavOption;
use App\Enums\StrategyKey;
use App\Enums\UserConfigKey;
use App\Enums\UserStatus;
use App\Enums\Watermark\FontOption;
use App\Enums\Watermark\ImageOption;
use App\Enums\Watermark\Mode;
use App\Exceptions\UploadException;
use App\Models\Group;
use App\Models\Image;
use App\Models\Strategy;
use App\Models\User;
use App\Utils;
use Aws\S3\S3Client;
use Illuminate\Support\Carbon;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Intervention\Image\Drivers\Gd\Driver as GdDriver;
use Intervention\Image\Drivers\Imagick\Driver as ImagickDriver;
use Intervention\Image\ImageManager;
use Intervention\Image\Interfaces\EncodedImageInterface;
use Intervention\Image\Interfaces\ImageInterface;
use Intervention\Image\Typography\Font;
use League\Flysystem\AwsS3V3\AwsS3V3Adapter;
use League\Flysystem\Filesystem;
use League\Flysystem\FilesystemAdapter;
use League\Flysystem\FilesystemException;
use League\Flysystem\Ftp\FtpAdapter;
use League\Flysystem\Ftp\FtpConnectionOptions;
use League\Flysystem\Local\LocalFilesystemAdapter;
use League\Flysystem\PhpseclibV3\SftpAdapter;
use League\Flysystem\PhpseclibV3\SftpConnectionProvider;
use League\Flysystem\WebDAV\WebDAVAdapter;
use Overtrue\Flysystem\Cos\CosAdapter;
use Overtrue\Flysystem\Qiniu\QiniuAdapter;
use Sabre\DAV\Client;
use TencentCloud\Common\Credential;
use TencentCloud\Common\Profile\ClientProfile;
use TencentCloud\Common\Profile\HttpProfile;
use TencentCloud\Ims\V20201229\ImsClient;
use TencentCloud\Ims\V20201229\Models\ImageModerationRequest;
use WispX\Flysystem\Upyun\UpyunAdapter;
use Zing\Flysystem\Oss\OssAdapter;
use OSS\OssClient;

class ImageService
{
    private const EXTENSION_MIME_MAP = [
        'jpg' => ['image/jpeg'],
        'jpeg' => ['image/jpeg'],
        'png' => ['image/png'],
        'gif' => ['image/gif'],
        'webp' => ['image/webp'],
        'bmp' => ['image/bmp', 'image/x-ms-bmp', 'image/x-windows-bmp'],
        'tif' => ['image/tiff'],
        'ico' => ['image/x-icon', 'image/vnd.microsoft.icon', 'image/ico', 'image/icon', 'image/png'],
        'psd' => ['image/vnd.adobe.photoshop', 'application/octet-stream'],
        'svg' => ['image/svg+xml', 'image/svg', 'text/xml', 'application/xml', 'text/plain'],
    ];

    private const RASTER_IMAGE_TYPES = [
        'jpg' => [IMAGETYPE_JPEG],
        'jpeg' => [IMAGETYPE_JPEG],
        'png' => [IMAGETYPE_PNG],
        'gif' => [IMAGETYPE_GIF],
        'webp' => [IMAGETYPE_WEBP],
        'bmp' => [IMAGETYPE_BMP],
        'tif' => [IMAGETYPE_TIFF_II, IMAGETYPE_TIFF_MM],
    ];

    /**
     * @param  Request  $request
     * @return Image
     * @throws UploadException
     */
    public function store(Request $request): Image
    {
        $file = $request->file('file');

        if (! $file instanceof UploadedFile || ! $file->isValid()) {
            throw new UploadException('无效的上传文件');
        }

        if (Auth::guest() && !Utils::config(ConfigKey::IsAllowGuestUpload, true)) {
            throw new UploadException('管理员关闭了游客上传');
        }

        $image = new Image();
        /** @var User|null $user */
        $user = $request->user();

        /** @var Group $group */
        $group = ! is_null($user) ? $user->group : Group::query()->where('is_guest', true)->first();
        // 组配置
        $configs = $group->configs;
        // 储存策略
        $strategies = $group->strategies()->get();
        if ($strategies->isEmpty()) {
            throw new UploadException('没有可用的储存，请联系管理员。');
        }

        $extension = strtolower($file->getClientOriginalExtension());

        if (! in_array($extension, $configs->get(GroupConfigKey::AcceptedFileSuffixes))) {
            throw new UploadException('不支持的文件类型');
        }

        if ($file->getSize() / 1024 > $configs->get(GroupConfigKey::MaximumFileSize)) {
            throw new UploadException("图片大小超出限制");
        }

        // 校验文件真实 MIME 与内容魔数，防止伪造后缀上传恶意文件
        $this->validateUploadedFile($file, $extension);

        // 图片所属组
        $image->group_id = $group->id;
        // 图片默认权限
        $image->permission = ImagePermission::Private;

        if ($request->has('strategy_id')) {
            if (! $strategy = $strategies->find($request->input('strategy_id'))) {
                throw new UploadException('选定的策略不存在');
            }
        } else {
            // 没有指定则选择第一个策略
            $strategy = $strategies->first();
        }

        $image->strategy_id = $strategy->id;

        // 默认储存策略
        if (! is_null($user)) {
            if (Utils::config(ConfigKey::IsUserNeedVerify) && ! $user->email_verified_at) {
                throw new UploadException('账户未验证');
            }

            if ($user->status !== UserStatus::Normal) {
                throw new UploadException('账号状态异常');
            }

            if ($file->getSize() / 1024 + $user->images()->sum('size') > $user->capacity) {
                throw new UploadException('储存空间不足');
            }

            // 图片保存至默认相册(若有)
            if ($albumId = $user->configs->get(UserConfigKey::DefaultAlbum)) {
                if ($user->albums()->where('id', $albumId)->exists()) {
                    $image->album_id = $albumId;
                }
            }

            $image->user_id = $user->id;
            // 用户设置的图片默认权限
            $image->permission = $user->configs->get(UserConfigKey::DefaultPermission, ImagePermission::Private);
        }

        // 上传频率限制
        $this->rateLimiter($configs, $request);

        $tempFiles = [];
        try {
            $svgDimensions = null;

            // 对 SVG 执行服务端净化，移除潜在的脚本与危险属性
            if ($extension === 'svg') {
                $sanitizer = new SvgSanitizer();
                $rawSvg = @file_get_contents($file->getRealPath());
                if ($rawSvg === false) {
                    throw new UploadException('无法读取上传的 SVG 文件');
                }
                $cleanSvg = $sanitizer->sanitize($rawSvg);
                $svgDimensions = $sanitizer->extractDimensions($cleanSvg);
                $tempPath = $this->createTempFilePath('svg_'.Str::random(16).'.svg');
                if (@file_put_contents($tempPath, $cleanSvg) === false) {
                    throw new UploadException('保存临时 SVG 文件失败');
                }
                $tempFiles[] = $tempPath;
                $file = new UploadedFile($tempPath, $file->getClientOriginalName(), 'image/svg+xml', null, true);
            }

            // 图片处理，跳过 ico gif svg
            if (! in_array($extension, ['ico', 'gif', 'svg'])) {
                // 图片保存质量与格式
                $quality = (int) $configs->get(GroupConfigKey::ImageSaveQuality, 75);
                $format = $configs->get(GroupConfigKey::ImageSaveFormat);
                if ($quality < 100 || $format) {
                    // 获取拓展名，判断是否需要转换
                    $format = strtolower((string) ($format ?: $extension));
                    $filename = Str::replaceLast($extension, $format, $file->getClientOriginalName());
                    $tempPath = $this->createTempFilePath('tmp_'.Str::random(16).'.'.$format);
                    $encoded = $this->encodeImageByExtension(
                        $this->createImageManager()->read($file->getRealPath()),
                        $format,
                        $quality
                    );
                    $encoded->save($tempPath);
                    $tempFiles[] = $tempPath;
                    $file = new UploadedFile($tempPath, $filename, $encoded->mediaType(), null, true);
                    // 重新设置拓展名
                    $extension = $format;
                }

                // 是否启用水印，覆盖原图片
                if (
                    $configs->get(GroupConfigKey::IsEnableWatermark) &&
                    collect($configs->get(GroupConfigKey::WatermarkConfigs))->get('mode', Mode::Overlay) == Mode::Overlay
                ) {
                    $watermarkImage = $this->stickWatermark($file, collect($configs->get(GroupConfigKey::WatermarkConfigs)));
                    $tempPath = $this->createTempFilePath('wm_'.Str::random(16).'.'.$extension);
                    $encoded = $this->encodeImageByExtension($watermarkImage, $extension, $quality);
                    $encoded->save($tempPath);
                    $tempFiles[] = $tempPath;
                    $file = new UploadedFile($tempPath, $file->getClientOriginalName(), $encoded->mediaType(), null, true);
                }
            }

            $filename = $this->replacePathname(
                $configs->get(GroupConfigKey::PathNamingRule).'/'.$configs->get(GroupConfigKey::FileNamingRule), $file,
            );
            $pathname = ltrim($filename.".{$extension}", '/');
            if (str_contains($pathname, '..') || str_contains($pathname, "\0")) {
                throw new UploadException('非法的文件保存路径');
            }

            if ($extension === 'svg' && is_array($svgDimensions)) {
                [$width, $height] = $svgDimensions;
            } else {
                [$width, $height] = @getimagesize($file->getRealPath()) ?: [400, 400];
            }

            $image->fill([
                'md5' => md5_file($file->getRealPath()),
                'sha1' => sha1_file($file->getRealPath()),
                'path' => $configs->get(GroupConfigKey::PathNamingRule) ? trim(dirname($pathname), './') : '',
                'name' => basename($pathname),
                'origin_name' => $file->getClientOriginalName(),
                'size' => $file->getSize() / 1024,
                'mimetype' => $extension === 'svg' ? 'image/svg+xml' : $file->getMimeType(),
                'extension' => strtolower($extension),
                'width' => $width,
                'height' => $height,
                'is_unhealthy' => false,
                'uploaded_ip' => $request->ip(),
            ]);

            $filesystem = new Filesystem($this->getAdapter($strategy));

            // 检测该策略是否存在该图片，有则只创建记录不保存文件
            /** @var Image $existing */
            $existing = Image::query()->when($image->strategy_id, function (Builder $builder, $id) {
                $builder->where('strategy_id', $id);
            })->where('md5', $image->md5)->where('sha1', $image->sha1)->first();
            if (is_null($existing)) {
                $handle = fopen($file->getRealPath(), 'r');
                try {
                    $filesystem->writeStream($pathname, $handle);
                } catch (FilesystemException $e) {
                    Utils::e($e, '保存图片时出现异常');
                    throw new UploadException(config('app.debug', false) ? $e->getMessage() : '图片上传失败');
                } finally {
                    if (is_resource($handle)) {
                        @fclose($handle);
                    }
                }
            } else {
                $image->fill($existing->only('path', 'name'));
            }

            // 增加当前用户的图片数量和相册图片数量
            $updateNum = function ($method) use ($user, $image) {
                DB::transaction(function () use ($method, $user, $image) {
                    if (! is_null($user)) {
                        $user->{$method}('image_num');
                    }
                    if (! is_null($image->album)) {
                        $image->album->{$method}('image_num');
                    }
                });
            };

            try {
                // 图片记录保存失败，删除物理文件
                if (! $image->save()) {
                    if (is_null($existing)) $filesystem->delete($image->pathname);
                    throw new \Exception('图片记录保存失败');
                }
                $updateNum('increment');
            } catch (\Throwable $e) {
                Utils::e($e, '保存图片记录时出现异常');
                throw new UploadException('图片记录保存失败');
            }

            // 图片检测，跳过 tif、ico、psd、svg 格式
            if ($configs->get(GroupConfigKey::IsEnableScan) && ! in_array($extension, ['psd', 'ico', 'tif', 'svg'])) {
                $scanConfigs = $configs->get(GroupConfigKey::ScanConfigs);
                if ($this->scan(
                    driver: $scanConfigs['driver'],
                    configs: collect($scanConfigs['drivers'][$scanConfigs['driver']]),
                    image: $image,
                    file: $file,
                )) {
                    // 标记 or 删除
                    if ($configs->get(GroupConfigKey::ScannedAction) === 'delete') {
                        $image->delete();
                        $updateNum('decrement');
                        throw new UploadException('图片涉嫌违规，禁止上传。');
                    } else {
                        $image->is_unhealthy = true;
                        $image->save();
                    }
                }
            }

            $this->makeThumbnail($image, $file);

            return $image;
        } finally {
            foreach ($tempFiles as $tempFile) {
                if (is_file($tempFile)) {
                    @unlink($tempFile);
                }
            }
        }
    }

    /**
     * 校验上传文件的真实 MIME 类型和文件头，阻断扩展名伪造。
     *
     * @throws UploadException
     */
    protected function validateUploadedFile(UploadedFile $file, string $extension): void
    {
        $realPath = $file->getRealPath();
        if (! $realPath || ! is_file($realPath)) {
            throw new UploadException('无法读取上传文件');
        }

        $allowedMimes = self::EXTENSION_MIME_MAP[$extension] ?? null;
        if (is_null($allowedMimes)) {
            throw new UploadException('不支持的文件类型');
        }

        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $detectedMime = strtolower((string) $finfo->file($realPath));
        if (! in_array($detectedMime, $allowedMimes, true)) {
            throw new UploadException('文件内容与扩展名不匹配');
        }

        if (isset(self::RASTER_IMAGE_TYPES[$extension])) {
            $imageInfo = @getimagesize($realPath);
            if ($imageInfo === false || ! in_array($imageInfo[2] ?? null, self::RASTER_IMAGE_TYPES[$extension], true)) {
                throw new UploadException('无效的图片文件内容');
            }
            return;
        }

        $header = @file_get_contents($realPath, false, null, 0, 16);
        if ($header === false || $header === '') {
            throw new UploadException('无法读取文件内容');
        }

        if ($extension === 'psd' && ! str_starts_with($header, '8BPS')) {
            throw new UploadException('无效的 PSD 文件');
        }

        if ($extension === 'ico') {
            $isIcoHeader = str_starts_with($header, "\x00\x00\x01\x00");
            $isPngHeader = str_starts_with($header, "\x89PNG\r\n\x1a\n");
            if (! $isIcoHeader && ! $isPngHeader) {
                throw new UploadException('无效的 ICO 文件');
            }
        }
    }

    protected function createTempFilePath(string $filename): string
    {
        $tempDir = storage_path('app/temp');
        if (! is_dir($tempDir)) {
            @mkdir($tempDir, 0755, true);
        }
        return $tempDir.DIRECTORY_SEPARATOR.$filename;
    }

    public function getAdapter(Strategy $strategy): FilesystemAdapter
    {
        $configs = $strategy->configs;
        return match ($strategy->key) {
            StrategyKey::Local => new LocalFilesystemAdapter(
                location: $configs->get(LocalOption::Root) ?: config('filesystems.disks.uploads.root')
            ),
            StrategyKey::S3 => new AwsS3V3Adapter(
                client: new S3Client([
                    'credentials' => [
                        'key'    => $configs->get(S3Option::AccessKeyId),
                        'secret' => $configs->get(S3Option::SecretAccessKey)
                    ],
                    'endpoint' => $configs->get(S3Option::Endpoint),
                    'region' => $configs->get(S3Option::Region),
                    'version' => '2006-03-01',
                ]),
                bucket: $configs->get(S3Option::Bucket),
            ),
            StrategyKey::Oss => new OssAdapter(
                ossClient: new OssClient($configs->get(
                    OssOption::AccessKeyId),
                    $configs->get(OssOption::AccessKeySecret),
                    $configs->get(OssOption::Endpoint),
                ),
                bucket: $configs->get(OssOption::Bucket),
            ),
            StrategyKey::Cos => new CosAdapter($configs->only([
                CosOption::AppId, CosOption::SecretId, CosOption::SecretKey, CosOption::Region, CosOption::Bucket,
            ])->toArray()),
            StrategyKey::Kodo => new QiniuAdapter(
                accessKey: $configs->get(KodoOption::AccessKey),
                secretKey: $configs->get(KodoOption::SecretKey),
                bucket: $configs->get(KodoOption::Bucket),
                domain: $configs->get(KodoOption::Url),
            ),
            StrategyKey::Uss => new UpyunAdapter(
                service: $configs->get(UssOption::Service),
                operator: $configs->get(UssOption::Operator),
                password: $configs->get(UssOption::Password),
                domain: $configs->get(UssOption::Url),
            ),
            StrategyKey::Sftp => new SftpAdapter(
                connectionProvider: new SftpConnectionProvider(
                    host: $configs->get(SftpOption::Host),
                    username: $configs->get(SftpOption::Username),
                    password: $configs->get(SftpOption::Password),
                    privateKey: $configs->get(SftpOption::PrivateKey),
                    passphrase: (string)$configs->get(SftpOption::Passphrase),
                    port: (int)$configs->get(SftpOption::Port),
                    useAgent: (bool)$configs->get(SftpOption::UseAgent)
                ),
                root: $configs->get(SftpOption::Root),
            ),
            StrategyKey::Ftp => new FtpAdapter(
                connectionOptions: FtpConnectionOptions::fromArray([
                    'host' => $configs->get(FtpOption::Host),
                    'root' => $configs->get(FtpOption::Root),
                    'port' => (int)$configs->get(FtpOption::Port),
                    'ssl' => (bool)$configs->get(FtpOption::Ssl),
                    'username' => $configs->get(FtpOption::Username),
                    'password' => $configs->get(FtpOption::Password),
                    'passive' => (bool)$configs->get(FtpOption::Passive),
                    'timeout' => 30,
                ]),
            ),
            StrategyKey::Webdav => new WebDAVAdapter(new Client(([
                'baseUri' => $configs->get(WebDavOption::BaseUri),
                'userName' => $configs->get(WebDavOption::Username),
                'password' => $configs->get(WebDavOption::Password),
                'authType' => (int)$configs->get(WebDavOption::AuthType),
            ])), $configs->get(WebDavOption::Prefix) ?: ''),
            StrategyKey::Minio => new AwsS3V3Adapter(
                client: new S3Client([
                    'credentials' => [
                        'key'    => $configs->get(MinioOption::AccessKey),
                        'secret' => $configs->get(MinioOption::SecretKey)
                    ],
                    'endpoint' => $configs->get(MinioOption::Endpoint),
                    'region' => $configs->get(MinioOption::Region),
                    'version' => '2006-03-01',
                    'bucket_endpoint' => (bool)$configs->get(MinioOption::BucketEndpoint),
                ]),
                bucket: $configs->get(MinioOption::Bucket),
            ),
        };
    }

    /**
     * @throws UploadException
     */
    protected function rateLimiter(Collection $configs, Request $request)
    {
        /** @var User|null $user */
        $user = $request->user();
        $carbon = Carbon::now();
        $array = [
            'minute' => ['key' => GroupConfigKey::LimitPerMinute, 'str' => '分钟'],
            'hours' => ['key' => GroupConfigKey::LimitPerHour, 'str' => '小时'],
            'days' => ['key' => GroupConfigKey::LimitPerDay, 'str' => '天'],
            'weeks' => ['key' => GroupConfigKey::LimitPerWeek, 'str' => '周'],
            'months' => ['key' => GroupConfigKey::LimitPerMonth, 'str' => '月'],
        ];

        foreach ($array as $key => $item) {
            $value = (int) $configs->get($item['key'], 0);
            if ($value <= 0) {
                continue;
            }
            $count = Image::query()->whereBetween('created_at', [
                $carbon->copy()->modify("-1 {$key}"), $carbon,
            ])->when(! is_null($user), function (Builder $builder) use ($user) {
                $builder->where('user_id', $user->id);
            }, function (Builder $builder) use ($request) {
                $builder->where('uploaded_ip', $request->ip())->whereNull('user_id');
            })->count();

            if ($count >= $value) {
                throw new UploadException("每{$item['str']}内你最多可以上传 {$value} 张图片");
            }
        }
    }

    /**
     * 检测图片是否违规
     *
     * @param $driver
     * @param  Collection  $configs
     * @param  Image  $image
     * @param  UploadedFile $file
     * @return bool true=违规
     * @throws UploadException
     */
    public function scan($driver, Collection $configs, Image $image, UploadedFile $file): bool
    {
        $flag = false;
        try {
            if ($driver === 'tencent') {
                // 图片大小不得超过 5mb
                if ($file->getSize() >= 5242880) {
                    return false;
                }

                $cred = new Credential($configs->get(TencentOption::SecretId), $configs->get(TencentOption::SecretKey));
                $httpProfile = new HttpProfile();
                $httpProfile->setEndpoint($configs->get(TencentOption::Endpoint));
                $clientProfile = new ClientProfile();
                $clientProfile->setHttpProfile($httpProfile);
                $client = new ImsClient($cred, $configs->get(TencentOption::Region), $clientProfile);
                $req = new ImageModerationRequest();
                $params = [
                    "FileContent" => base64_encode($file->getContent()),
                ];
                if ($configs->get(TencentOption::BizType)) {
                    $params['BizType'] = $configs->get(TencentOption::BizType);
                }
                $req->fromJsonString(json_encode($params));
                $resp = $client->ImageModeration($req);

                if ($resp->getSuggestion() === 'Block') {
                    $flag = true;
                }
            }

            if ($driver === 'aliyun') {
                if (! class_exists(AlibabaCloud::class) || ! class_exists(Green::class)) {
                    throw new UploadException('阿里云内容安全旧版 SDK 已移除，请改用其他审核驱动');
                }
                // 20 mb以内、宽高不超过 30000px
                if ($file->getSize() >= 20971520 || $image->width >= 30000 || $image->height >= 30000) {
                    return false;
                }

                AlibabaCloud::accessKeyClient(
                    $configs->get(AliyunOption::AccessKeyId),
                    $configs->get(AliyunOption::AccessKeySecret),
                )->regionId($configs->get(AliyunOption::RegionId))->asDefaultClient();
                $task = ['dataId' => $image->id, 'url' => $image->url];
                $response = Green::v20180509()->imageSyncScan()->body(json_encode([
                    'tasks' => [$task],
                    'scenes' => $configs->get(AliyunOption::Scenes),
                    'bizType' => $configs->get(AliyunOption::BizType)
                ]))->request();
                if (200 != $response->get('code')) {
                    throw new \Exception("detect not success. code:" . $response->get('code'));
                }
                if ($result = $response->data[0] ?? null) {
                    if (200 == $result->code) {
                        foreach ($result->results as $item) {
                            if ($item->suggestion === 'block') {
                                $flag = true;
                            }
                        }
                    }
                }
            }

            if ($driver === 'nsfwjs') {
                // 不支持 bmp 格式
                if ($image->extension === 'bmp') {
                    return false;
                }
                $response = Http::timeout(180)->withOptions(['timeout' => 180])->attach(
                    $configs->get(NsfwJsOption::AttrName, 'image'), $file->getContent(), $file->getClientOriginalName(),
                )->post($configs->get(NsfwJsOption::ApiUrl));
                $ratio = $configs->get(NsfwJsOption::Threshold, 60) / 100;

                if ($response->json('hentai', 0.00) >= $ratio) {
                    $flag = true;
                }

                if ($response->json('porn', 0.00) >= $ratio) {
                    $flag = true;
                }

                if ($response->json('sexy', 0.00) >= $ratio) {
                    $flag = true;
                }
            }
        } catch (\Throwable $e) {
            throw new UploadException('Scan: '.$e->getMessage());
        }

        return $flag;
    }

    public function createImageManager(): ImageManager
    {
        $driver = strtolower((string) config('image.driver', 'imagick'));

        return match ($driver) {
            'gd' => new ImageManager(new GdDriver()),
            default => new ImageManager(new ImagickDriver()),
        };
    }

    public function encodeImageByExtension(ImageInterface $image, string $extension, int $quality = 75): EncodedImageInterface
    {
        $quality = max(1, min(100, $quality));

        return match (strtolower($extension)) {
            'jpg', 'jpeg' => $image->toJpeg($quality),
            'png' => $image->toPng(),
            'webp' => $image->toWebp($quality),
            'gif' => $image->toGif(),
            'bmp' => $image->toBmp(),
            'tif', 'tiff' => $image->toTiff($quality),
            default => $image->encodeByExtension($extension),
        };
    }

    /**
     * 合成水印
     *
     * @param  mixed  $image
     * @param  Collection  $configs
     * @return ImageInterface
     */
    public function stickWatermark(mixed $image, Collection $configs): ImageInterface
    {
        $driver = $configs->get('driver');
        $options = collect($configs->get("drivers")[$driver]);
        $manager = $this->createImageManager();
        $image = $manager->read($image instanceof UploadedFile ? $image->getRealPath() : $image);

        $position = (string) $options->get(FontOption::Position, 'bottom-right');
        $offsetX = (int) $options->get(FontOption::X, 10);
        $offsetY = (int) $options->get(FontOption::Y, 10);
        $opacity = $driver === 'image' ? max(0, min(100, (int) $options->get(ImageOption::Opacity, 100))) : 100;

        $watermark = $this->getWatermark($driver, $options);

        // 原图宽高
        $imageWidth = $image->width();
        $imageHeight = $image->height();

        // 水印画布宽高
        $watermarkWidth = $watermark->width();
        $watermarkHeight = $watermark->height();

        if ($position === 'tiled') {
            // 平铺水印
            $stepX = max(1, $watermarkWidth + $offsetX);
            $stepY = max(1, $watermarkHeight + $offsetY);
            for ($x = 0; $x < $imageWidth; $x += $stepX) {
                for ($y = 0; $y < $imageHeight; $y += $stepY) {
                    $image->place($watermark, 'top-left', $x, $y, $opacity);
                }
            }
        } else {
            $image->place($watermark, $position, $offsetX, $offsetY, $opacity);
        }

        return $image;
    }

    /**
     * 生成缩略图，缩略图目录必须在 public 目录下，且该目录必须存在
     *
     * @param mixed $image 图片数据
     * @param mixed $data 物理图片数据
     * @param int $max 最大宽高
     * @param bool $force 是否强制覆盖
     * @return void
     */
    public function makeThumbnail(Image $image, mixed $data, int $max = 400, bool $force = false): void
    {
        $pathname = public_path($image->getThumbnailPathname());

        if (! file_exists($pathname) || $force) {
            try {
                // 创建文件夹
                if (! is_dir(dirname($pathname))) {
                    @mkdir(dirname($pathname), 0755, true);
                }

                // 生成缩略图，svg等格式本身体积足够小且网页原生支持(比生成的png缩略图还小)，不用生成缩略图，直接复制净化后的文件
                if ($image->extension === 'svg') {
                    if ($data instanceof UploadedFile) {
                        copy($data->getPathname(), $pathname);
                    } elseif (is_string($data)) {
                        file_put_contents($pathname, (new SvgSanitizer())->sanitize($data));
                    }
                } else {
                    @ini_set('memory_limit', '512M');

                    $img = $this->createImageManager()->read($data instanceof UploadedFile ? $data->getRealPath() : $data);

                    $width = $w = $image->width;
                    $height = $h = $image->height;

                    if ($w > $max || $h > $max) {
                        $scale = min($max / $w, $max / $h);
                        $width  = max(1, (int) ($w * $scale));
                        $height = max(1, (int) ($h * $scale));
                    }

                    $img->coverDown($width, $height)->toPng()->save($pathname);
                }
            } catch (\Throwable $e) {
                Utils::e($e, '生成缩略图时出现异常');
            }
        }
    }

    /**
     * 获取水印画布
     *
     * @param  string  $driver
     * @param  Collection  $options
     * @return ImageInterface
     */
    private function getWatermark(string $driver, Collection $options): ImageInterface
    {
        $manager = $this->createImageManager();

        if ($driver === 'image') {
            $watermarkPath = $this->resolveSafePublicStoragePath((string) $options->get(ImageOption::Image));
            $watermark = $manager->read($watermarkPath);
            $rotate = (float) $options->get(ImageOption::Rotate, 0);
            $width = (int) $options->get(ImageOption::Width, 0);
            $height = (int) $options->get(ImageOption::Height, 0);

            if ($rotate != 0.0) {
                $watermark->rotate($rotate, 'rgba(0, 0, 0, 0)');
            }

            if ($width + $height > 0) {
                $watermark->scaleDown(width: $width ?: null, height: $height ?: null);
            }
            return $watermark;
        } else {
            $text = urldecode((string) $options->get(FontOption::Text, Utils::config(ConfigKey::AppName)));
            $fontPath = $this->resolveSafePublicStoragePath((string) $options->get(FontOption::Font));
            $font = (new Font())
                ->setFilename($fontPath)
                ->setSize((float) $options->get(FontOption::Size, 50))
                ->setAngle((float) $options->get(FontOption::Angle, 0))
                ->setColor((string) $options->get(FontOption::Color, '000000'))
                ->setValignment('top');
            $box = $manager->driver()->fontProcessor()->boxSize($text, $font);
            $canvas = $manager->create(max(1, $box->width()), max(1, $box->height()));
            $canvas->text($text, 0, 0, $font);
            return $canvas;
        }
    }

    /**
     * 确保水印资源路径严格位于 storage/app/public 目录内，防止路径穿越。
     *
     * @throws UploadException
     */
    private function resolveSafePublicStoragePath(string $relativePath): string
    {
        $baseDir = realpath(storage_path('app/public'));
        $target = realpath(storage_path('app/public/'.ltrim($relativePath, '/\\')));
        if ($baseDir === false || $target === false || ! str_starts_with($target, $baseDir.DIRECTORY_SEPARATOR) || ! is_file($target)) {
            throw new UploadException('无效的水印资源路径');
        }
        return $target;
    }

    protected function replacePathname(string $pathname, UploadedFile $file): string
    {
        $rawFilename = basename(Str::replaceLast('.'.$file->getClientOriginalExtension(), '', $file->getClientOriginalName()));
        $safeFilename = preg_replace('/[\\\\\/:*?"<>|\x00-\x1F]+/', '_', $rawFilename) ?? '';
        $safeFilename = trim(str_replace('..', '', $safeFilename), '. ');
        if ($safeFilename === '') {
            $safeFilename = uniqid();
        }

        $array = [
            '{Y}' => date('Y'),
            '{y}' => date('y'),
            '{m}' => date('m'),
            '{d}' => date('d'),
            '{timestamp}' => time(),
            '{uniqid}' => uniqid(),
            '{md5}' => md5(microtime().Str::random()),
            '{md5-16}' => substr(md5(microtime().Str::random()), 0, 16),
            '{str-random-16}' => Str::random(),
            '{str-random-10}' => Str::random(10),
            '{filename}' => $safeFilename,
            '{uid}' => Auth::check() ? Auth::id() : 0,
        ];
        return trim(str_replace(array_keys($array), array_values($array), $pathname), '/');
    }
}
