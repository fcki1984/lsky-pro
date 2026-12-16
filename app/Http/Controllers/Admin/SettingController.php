<?php

namespace App\Http\Controllers\Admin;

use App\Enums\ConfigKey;
use App\Http\Controllers\Controller;
use App\Mail\Test;
use App\Models\Config;
use App\Services\UpgradeService;
use App\Utils;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Mail;
use Illuminate\View\View;

class SettingController extends Controller
{
    public function index(): View
    {
        $configs = Utils::config();
        return view('admin.setting.index', compact('configs'));
    }

    private const EDITABLE_CONFIG_KEYS = [
        ConfigKey::AppName,
        ConfigKey::SiteKeywords,
        ConfigKey::SiteDescription,
        ConfigKey::SiteNotice,
        ConfigKey::IcpNo,
        ConfigKey::IsEnableRegistration,
        ConfigKey::IsEnableGallery,
        ConfigKey::IsEnableApi,
        ConfigKey::IsAllowGuestUpload,
        ConfigKey::UserInitialCapacity,
        ConfigKey::IsUserNeedVerify,
        ConfigKey::Mail,
        ConfigKey::Group,
    ];

    public function save(Request $request): Response
    {
        foreach ($request->only(self::EDITABLE_CONFIG_KEYS) as $key => $value) {
            Config::query()->where('name', $key)->update(['value' => $value]);
        }
        Cache::flush();
        return $this->success('保存成功');
    }

    public function mailTest(Request $request): Response
    {
        try {
            Mail::to($request->post('email'))->send(new Test());
        } catch (\Throwable $e) {
            return $this->fail($e->getMessage());
        }
        return $this->success('发送成功');
    }

    public function checkUpdate(): Response
    {
        return $this->success('success', [
            'is_update' => false,
            'message' => '在线自动升级已禁用，请通过自维护 Git 仓库进行更新。',
        ]);
    }

    public function upgrade(): Response
    {
        return $this->fail('在线自动升级已禁用，请通过自维护 Git 仓库进行更新。')->setStatusCode(403);
    }

    public function upgradeProgress(): Response
    {
        return $this->success('success', null);
    }
}
