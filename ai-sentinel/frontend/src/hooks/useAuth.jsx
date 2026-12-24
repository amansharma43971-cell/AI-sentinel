import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api, clearTokens, getToken, setTokens } from '../services/api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  const loadSession = useCallback(async () => {
    const token = getToken();
    if (!token) {
      setUser(null);
      setLoading(false);
      return;
    }
    try {
      const profile = await api.me();
      setUser(profile);
    } catch {
      clearTokens();
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSession();
    const onUnauth = () => {
      setUser(null);
      clearTokens();
    };
    window.addEventListener('sentinel:unauthorized', onUnauth);
    return () => window.removeEventListener('sentinel:unauthorized', onUnauth);
  }, [loadSession]);

  const login = async (username, password, remember = true) => {
    const data = await api.login(username, password);
    setTokens(data.access_token, data.refresh_token, remember);
    setUser(data.user);
    return data.user;
  };

  const register = async (payload) => {
    const data = await api.register(payload);
    setTokens(data.access_token, data.refresh_token, true);
    setUser(data.user);
    return data.user;
  };

  const logout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore if token already expired
    }
    clearTokens();
    setUser(null);
  };

  const refreshUser = async () => {
    const profile = await api.me();
    setUser(profile);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        isAuthenticated: Boolean(user),
        isAdmin: user?.role === 'admin',
        login,
        register,
        logout,
        refreshUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
