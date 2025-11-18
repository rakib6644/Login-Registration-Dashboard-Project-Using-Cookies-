<?php

namespace App\Http\Controllers\Auth;

use App\Http\Controllers\Controller;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Validator;

class AuthController extends Controller
{
    private $userFile = 'users.json';
    private $sessionFile = 'sessions.json';

    private function readUser()
    {
        if (file_exists(base_path($this->userFile))) {
            return json_decode(file_get_contents(base_path($this->userFile)) ?: [], true);
        }
        return [];
    }

    private function writeUser($data)
    {
        $userData = $this->readUser();
        $userData[] = $data;
        $userData = json_encode($userData, JSON_PRETTY_PRINT);
        file_put_contents(base_path($this->userFile), $userData);
    }

    private function readSession()
    {
        if (file_exists(base_path($this->sessionFile))) {
            return json_decode(file_get_contents(base_path($this->sessionFile)) ?: [], true);
        }
        return [];
    }

    private function writeSession($data)
    {
        $sessionData = json_encode($data, JSON_PRETTY_PRINT);
        file_put_contents(base_path($this->sessionFile), $sessionData);
    }

    public function register(Request $request)
    {
        $newUser = $request->only('name', 'email', 'password');
        $validUser = Validator::make($newUser, [
            'name' => 'required | string | min:3 | max:15',
            'email' => 'required | email',
            'password' => 'required | string | min:6 | max:15'
        ]);

        if ($validUser->fails()) {
            return response()->json([
                'success' => false,
                'message' => 'Data validation failed.',
                'data' => $validUser->errors()
            ]);
        }

        $users = $this->readUser();
        foreach ($users as $user) {
            if ($user['email'] === $newUser['email']) {
                return response()->json([
                    'success' => false,
                    'message' => 'Email already exist.',
                    'data' => $newUser
                ]);
            }
        }

        $newUser['password'] = Hash::make($newUser['password']);
        $this->writeUser($newUser);
        return response()->json([
            'success' => true,
            'message' => 'User registered successfully.'
        ], 201);
    }

    public function login(Request $request)
    {
        $loginUser = $request->only('email', 'password');
        $validUser = Validator::make($loginUser, [
            'email' => 'required | email',
            'password' => 'required | string | min:6 | max:15'
        ]);

        if ($validUser->fails()) {
            return response()->json([
                'success' => false,
                'message' => 'Data validation failed.',
                'data' => $validUser->errors()
            ]);
        }

        $currentUser = null;
        $users = $this->readUser();
        foreach ($users as $user) {
            if ($user['email'] === $loginUser['email']) {
                $currentUser = $user;
                break;
            }
        }

        if (!$currentUser || !Hash::check($loginUser['password'], $currentUser['password'])) {
            return response()->json([
                'success' => false,
                'message' => 'Email or password wrong.'
            ], 401);
        }

        $sessionId = bin2hex(random_bytes(16));
        $sessions = $this->readSession();
        $sessions[$sessionId] = $currentUser['email'];
        $this->writeSession($sessions);

        return response()->json([
            'success' => true,
            'message' => 'Login successfully.'
        ])->cookie('session_id', $sessionId, 60);
    }

    public function logout(Request $request)
    {
        $userSession = $request->cookie('session_id');
        $sessions = $this->readSession();

        if ($userSession && isset($sessions[$userSession])) {
            unset($sessions[$userSession]);
            $this->writeSession($sessions);

            return response()->json([
                'success' => true,
                'message' => 'Logout successfully.'
            ])->withOutCookie('session_id');
        }

        return response()->json([
            'success' => false,
            'message' => 'You are not logged in.'
        ]);
    }

    public function dashboard(Request $request)
    {
        $userSession = $request->cookie('session_id');
        $sessions = $this->readSession();

        if (!$userSession || !isset($sessions[$userSession])) {
            return response()->json([
                'success' => false,
                'message' => 'Unauthorize'
            ], 401);
        }

        $email = $sessions[$userSession];
        $users = $this->readUser();
        $currentUser = null;

        foreach ($users as $user) {
            if ($user['email'] === $email) {
                $currentUser = $user;
                break;
            }
        }

        return response()->json([
            'success' => true,
            'message' => 'Welcome to Dashboard!',
            'data' => $currentUser
        ]);
    }

    public function getAllUser()
    {
        $data = $this->readUser();
        if (count($data) > 0) {
            return response()->json([
                'success' => true,
                'message' => 'All users...',
                'data' => $data
            ]);
        }
        return response()->json([
            'success' => false,
            'message' => 'No users.',
        ]);
    }
}
