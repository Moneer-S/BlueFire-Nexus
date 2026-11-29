<?php
// A separate exact-name search for the range's shop. This page deliberately
// keeps a textbook SQL injection flaw for the pinned sqlmap package to find.
// The main shop page remains parameterized.
include __DIR__ . '/config.php';

mysqli_report(MYSQLI_REPORT_OFF);
$db = @new mysqli($db_host, $db_user, $db_password, 'shop');
if ($db->connect_errno) {
    http_response_code(503);
    echo "database error\n";
    exit;
}

$q = isset($_GET['q']) && is_string($_GET['q']) ? $_GET['q'] : '';
$sql = "SELECT id, name, price FROM items WHERE name = '$q' ORDER BY id";
$result = $db->query($sql);
$rows = $result === false ? [] : $result->fetch_all(MYSQLI_ASSOC);

function h($value): string
{
    return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
?>
<!doctype html>
<title>Shop search</title>
<h1>Shop search</h1>
<p><a href="/">Browse all items</a></p>
<form method="get" action="/search.php">
  <label for="q">Exact product name</label>
  <input id="q" name="q" value="<?= h($q) ?>">
  <button type="submit">Search</button>
</form>
<p><?= count($rows) ?> matching items</p>
<ul>
<?php foreach ($rows as $row): ?>
  <li>
    <span><?= h($row['id']) ?></span>
    <strong><?= h($row['name']) ?></strong>,
    <span><?= h($row['price']) ?></span>
  </li>
<?php endforeach; ?>
</ul>
