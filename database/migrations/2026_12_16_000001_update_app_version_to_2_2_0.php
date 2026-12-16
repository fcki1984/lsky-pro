<?php

use App\Enums\ConfigKey;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (Schema::hasTable('configs')) {
            DB::table('configs')
                ->where('name', ConfigKey::AppVersion)
                ->update(['value' => 'V 2.2.0', 'updated_at' => now()]);
            Cache::forget('configs');
        }
    }

    public function down(): void
    {
        if (Schema::hasTable('configs')) {
            DB::table('configs')
                ->where('name', ConfigKey::AppVersion)
                ->update(['value' => 'V 2.1', 'updated_at' => now()]);
            Cache::forget('configs');
        }
    }
};
