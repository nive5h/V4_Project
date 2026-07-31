import React, { createContext, useState, useContext, useEffect } from 'react';

const API_BASE_URL = import.meta.env.VITE_API_URL || (typeof window !== 'undefined' && (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') ? 'http://localhost:5000' : '');
const AuthContext = createContext(null);

export const AuthProvider = ({ children }) => {
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Check if user session exists in localStorage
    const savedUser = localStorage.getItem('sentinel_admin');
    if (savedUser) {
      try {
        const parsed = JSON.parse(savedUser);
        setUser(parsed);
        setIsAuthenticated(true);
      } catch (e) {
        localStorage.removeItem('sentinel_admin');
      }
    }
    setLoading(false);
  }, []);

  const login = async (adminId, password, remember) => {
    const normalizedId = adminId.trim().toLowerCase();
    
    if (!normalizedId || !password) {
      throw new Error('Admin ID and password are required.');
    }

    try {
      const response = await fetch(`${API_BASE_URL}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: normalizedId, password })
      });

      const resData = await response.json();
      if (!response.ok) {
        throw new Error(resData.error || 'Invalid credentials.');
      }

      const userData = {
        username: normalizedId,
        id: normalizedId.includes('@') ? normalizedId.split('@')[0].toUpperCase() : 'ADM-01-ALPHA',
        email: normalizedId.includes('@') ? normalizedId : 'admin@sentinel.ai',
        role: 'SUPER_ADMIN',
        loginTime: new Date().toISOString()
      };

      if (remember) {
        localStorage.setItem('sentinel_admin', JSON.stringify(userData));
      }
      setUser(userData);
      setIsAuthenticated(true);
      return userData;
    } catch (err) {
      throw new Error(err.message || 'Server connection error.');
    }
  };

  const updatePassword = async (adminId, newPassword) => {
    const normalizedId = adminId.trim().toLowerCase();
    
    if (!normalizedId || !newPassword) {
      throw new Error('Admin ID and new password are required.');
    }

    try {
      const response = await fetch(`${API_BASE_URL}/api/auth/reset-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: normalizedId,
          clearanceCode: 'nivesh',
          newPassword
        })
      });

      const resData = await response.json();
      if (!response.ok) {
        throw new Error(resData.error || 'Failed to update credentials.');
      }
      return true;
    } catch (err) {
      throw new Error(err.message || 'Server connection error.');
    }
  };

  const forgotPassword = async (email) => {
    const normalizedEmail = email.trim().toLowerCase();
    
    if (!normalizedEmail) {
      throw new Error('Email is required.');
    }

    try {
      const response = await fetch(`${API_BASE_URL}/api/auth/forgot-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: normalizedEmail })
      });

      const resData = await response.json();
      if (!response.ok) {
        throw new Error(resData.error || 'Failed to send reset link.');
      }
      return resData;
    } catch (err) {
      throw new Error(err.message || 'Server connection error.');
    }
  };

  const confirmResetPassword = async (token, newPassword) => {
    if (!token || !newPassword) {
      throw new Error('Token and new password are required.');
    }

    try {
      const response = await fetch(`${API_BASE_URL}/api/auth/reset-password-confirm`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, newPassword })
      });

      const resData = await response.json();
      if (!response.ok) {
        throw new Error(resData.error || 'Failed to reset password.');
      }
      return resData;
    } catch (err) {
      throw new Error(err.message || 'Server connection error.');
    }
  };

  const logout = () => {
    localStorage.removeItem('sentinel_admin');
    setUser(null);
    setIsAuthenticated(false);
  };

  return (
    <AuthContext.Provider value={{ isAuthenticated, user, loading, login, logout, updatePassword, forgotPassword, confirmResetPassword }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
