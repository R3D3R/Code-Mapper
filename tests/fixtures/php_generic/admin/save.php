<?php
define('IN_APP', true);
require __DIR__ . '/../inc/functions.php';
if (!is_admin_user()) {
    die('no');
}
$data = unserialize(base64_decode($_POST['blob']));
file_put_contents('/tmp/' . $_POST['name'], $data);
echo $_SESSION['last'];
