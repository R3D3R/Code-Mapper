<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class PostController extends Controller
{
    public function index(Request $request)
    {
        $sort = $request->input('sort');
        $rows = DB::select('SELECT * FROM posts ORDER BY ' . $sort);
        return view('post', ['rows' => $rows]);
    }

    public function show(Request $request, $id)
    {
        return DB::table('posts')->whereRaw('id = ' . (int) $request->query('id'))->get();
    }

    public function destroy($id)
    {
        $this->authorize('delete-post');
        DB::table('posts')->where('id', $id)->delete();
        return back();
    }

    public function report(Request $request)
    {
        return $request->input('q');
    }
}
