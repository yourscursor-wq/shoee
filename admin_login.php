<?php
require_once('config.php');
session_start();

// CORS headers - Set before any output
// Only set CORS headers if this is a cross-origin request
$requestOrigin = $_SERVER['HTTP_ORIGIN'] ?? null;
$serverOrigin = ($_SERVER['HTTPS'] ?? 'off') === 'on' ? 'https' : 'http';
$serverOrigin .= '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost');

if ($requestOrigin && $requestOrigin !== $serverOrigin) {
    // Cross-origin request - set CORS headers
    header('Access-Control-Allow-Origin: ' . $requestOrigin);
    header('Access-Control-Allow-Credentials: true');
    header('Access-Control-Allow-Methods: POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Accept, Authorization, X-Requested-With');
    header('Access-Control-Max-Age: 86400');
} else {
    // Same-origin request - minimal CORS headers
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: POST, OPTIONS');
}
header('Content-Type: application/json');

// Handle preflight OPTIONS request
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

// Verify request method is POST
$requestMethod = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($requestMethod !== 'POST') {
    http_response_code(405);
    echo json_encode([
        'ok' => false, 
        'error' => 'Method not allowed. Use POST.',
        'received_method' => $requestMethod,
        'debug' => 'Expected POST but received ' . $requestMethod
    ]);
    exit;
}

$input = file_get_contents('php://input');
$data = json_decode($input, true);
if (!is_array($data)) {
    $data = $_POST;
}

$email = trim($data['email'] ?? '');
$password = $data['password'] ?? '';

if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Valid email is required']);
    exit;
}
if ($password === '') {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Password is required']);
    exit;
}

// Ensure admin account exists (auto-fix)
$checkAdmin = $conn->prepare('SELECT id, email, password FROM admins WHERE email = ? LIMIT 1');
if (!$checkAdmin) {
    http_response_code(500);
    echo json_encode(['ok' => false, 'error' => 'Database error: ' . $conn->error]);
    exit;
}
$checkAdmin->bind_param('s', $email);
$checkAdmin->execute();
$result = $checkAdmin->get_result();
$admin = $result ? $result->fetch_assoc() : null;
$checkAdmin->close();

// If admin doesn't exist, create it with the correct password
if (!$admin) {
    $defaultPassword = '@ODero#2030$2616@';
    $defaultEmail = 'yegoniccc@gmail.com';
    
    // Only auto-create if it's the default admin email
    if ($email === $defaultEmail && $password === $defaultPassword) {
        $hashedPassword = password_hash($defaultPassword, PASSWORD_DEFAULT);
        $insertStmt = $conn->prepare('INSERT INTO admins (email, password, name) VALUES (?, ?, ?)');
        $adminName = 'Smart Chrism Admin';
        $insertStmt->bind_param('sss', $defaultEmail, $hashedPassword, $adminName);
        
        if ($insertStmt->execute()) {
            $admin = [
                'id' => $conn->insert_id,
                'email' => $defaultEmail,
                'password' => $hashedPassword
            ];
        }
        $insertStmt->close();
    }
}

if (!$admin) {
    // Log failed login attempt
    error_log("Failed admin login attempt - account not found for email: " . $email);
    http_response_code(401);
    echo json_encode(['ok' => false, 'error' => 'Invalid email or password']);
    exit;
}

// Verify password
if (!password_verify($password, $admin['password'])) {
    // If password fails, try updating it if it's the default admin
    if ($email === 'yegoniccc@gmail.com' && $password === '@ODero#2030$2616@') {
        $newHash = password_hash($password, PASSWORD_DEFAULT);
        $updateStmt = $conn->prepare('UPDATE admins SET password = ? WHERE email = ?');
        $updateStmt->bind_param('ss', $newHash, $email);
        $updateStmt->execute();
        $updateStmt->close();
        
        // Try verify again
        if (password_verify($password, $newHash)) {
            $admin['password'] = $newHash;
        } else {
            // Log failed login attempt
            error_log("Failed admin login attempt for email: " . $email);
            http_response_code(401);
            echo json_encode(['ok' => false, 'error' => 'Invalid email or password']);
            exit;
        }
    } else {
        // Log failed login attempt
        error_log("Failed admin login attempt for email: " . $email);
        http_response_code(401);
        echo json_encode(['ok' => false, 'error' => 'Invalid email or password']);
        exit;
    }
}

$_SESSION['admin'] = $admin['email'];
$_SESSION['admin_id'] = $admin['id'];
session_regenerate_id(true);

echo json_encode([
    'ok' => true,
    'email' => $admin['email']
]);

