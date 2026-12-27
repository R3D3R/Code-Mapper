<?php
define('FIXTURE_ROOT', __DIR__);

function literal_path() { require 'parts/a.php'; }
function directory_path() { include_once __DIR__ . '/parts/a.php'; }
function constant_path() { require_once FIXTURE_ROOT . '/parts/a.php'; }
function local_path() {
    $base = __DIR__ . '/parts/';
    $path = $base . 'a.php';
    include $path;
}
function reassigned_path() {
    $path = __DIR__ . '/parts/a.php';
    $path = __DIR__ . '/parts/b.php';
    include $path;
}
function quoted_path() { include __DIR__ . '/parts/a)b.php'; }
function logical_tail() { include __DIR__ . '/parts/a.php' or die($_GET['ignored']); }
function nested_argument() { consume(include __DIR__ . '/parts/a.php', $_GET['context']); }
function conditional_path($condition) {
    include ($condition ? __DIR__ . '/parts/a.php' : __DIR__ . '/parts/b.php');
}
function partly_unknown_path($path, $condition) {
    include ($condition ? __DIR__ . '/parts/a.php' : $path);
}
function helper_path() { include resolve_runtime_template(); }
function unknown_constant_path() { require RUNTIME_TEMPLATE_PATH; }
function literal_dollar_path() { include __DIR__ . '/parts/$name.php'; }

function direct_input() { include $_GET['page']; }
function assigned_input() {
    $path = $_POST['fragment'];
    require_once $path;
}
function load_file($path) { require $path; }
function parameter_input() { load_file($_GET['layout']); }
function requested_file() { return $_POST['template']; }
function returned_input() { include_once requested_file(); }
function included_return() { return include $_GET['return_file']; }
function constant_control() { include __DIR__ . '/parts/a.php'; }
function unserialize_control() { return unserialize($_POST['payload']); }
function dynamic_call_control($callback) { $callback(); }
