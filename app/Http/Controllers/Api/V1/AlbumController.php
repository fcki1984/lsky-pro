<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\Album;
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

class AlbumController extends Controller
{
    public function index(Request $request): Response
    {
        /** @var User $user */
        $user = Auth::user();
        $albums = $user->albums()->filter($request)->paginate(40);
        $albums->getCollection()->each(function (Album $album) {
            $album->setVisible(['id', 'name', 'intro', 'image_num']);
        });
        return $this->success('success', $albums);
    }

    public function destroy(Request $request): Response
    {
        /** @var User $user */
        $user = Auth::user();
        /** @var Album|null $album */
        $album = $user->albums()->find($request->route('id'));
        if ($album) {
            DB::transaction(function () use ($user, $album) {
                $album->images()->update(['album_id' => null]);
                $album->delete();
                $user->album_num = $user->albums()->count();
                $user->save();
            });
        }
        return $this->success('删除成功');
    }
}
