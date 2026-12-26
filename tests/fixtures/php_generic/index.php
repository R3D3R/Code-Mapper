<?php
define('IN_APP', true);
$root_path = './';
$phpEx = 'php';
require $root_path . 'inc/functions.' . $phpEx;
session_start();

$id = $_GET['id'];
$row = get_item($id);
echo '<a href="' . $_GET['return'] . '">' . htmlspecialchars($row['name']) . '</a>';
if (isset($_GET['next'])) {
    header('Location: ' . $_GET['next']);
}
$_SESSION['last'] = $_GET['q'];
