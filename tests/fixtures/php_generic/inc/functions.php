<?php
if (!defined('IN_APP')) {
    exit;
}

function db()
{
    return new mysqli('localhost', 'u', 'p', 'app');
}

function get_item($id)
{
    $sql = "SELECT * FROM items WHERE id = " . $id;
    return db()->query($sql)->fetch_assoc();
}

function load_plugin($name)
{
    include __DIR__ . '/plugins/' . $name . '.php';
}

function is_admin_user()
{
    return !empty($_SESSION['admin']);
}
