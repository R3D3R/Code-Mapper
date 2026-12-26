<?php

use App\Http\Controllers\PostController;
use Illuminate\Support\Facades\Route;

Route::get('/posts', [PostController::class, 'index']);
Route::get('/go', function () {
    return redirect(request('next'));
});

Route::middleware(['auth'])->prefix('admin')->group(function () {
    Route::post('/posts/{id}/delete', [PostController::class, 'destroy']);
    Route::get('/report', 'App\Http\Controllers\PostController@report')->middleware('can:view-reports');
});
