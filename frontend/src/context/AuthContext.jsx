/* eslint-disable react-refresh/only-export-components */
// frontend/src/context/AuthContext.jsx
import { createContext, useState, useEffect } from 'react';
import api from '../api/client.js';
import { AppBootSkeleton } from '../components/Skeleton.jsx';

export const AuthContext = createContext();

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [showRegister, setShowRegister] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const handleUnauthorized = () => {
      console.warn('Session expired or unauthorized. Disconnecting.');
      setUser(null);
    };

    window.addEventListener('auth:unauthorized', handleUnauthorized);
    return () => window.removeEventListener('auth:unauthorized', handleUnauthorized);
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('family_invite') || window.location.pathname === '/register') {
      setShowRegister(true);
    }
  }, []);

  useEffect(() => {
    const checkSession = async () => {
      try {
        const res = await api.get('/auth/session');
        if (res.data?.authenticated && res.data?.user) {
          setUser(res.data.user);
        } else {
          setUser(null);
        }
      } catch {
        setUser(null);
      } finally {
        setLoading(false);
      }
    };
    checkSession();
  }, []);

  const login = async (email, password) => {
    const res = await api.post('/auth/login', { email, password });
    setUser({
      id: res.data.id,
      name: res.data.name,
      role: res.data.role,
      photo: res.data.photo,
      stamp: res.data.stamp
    });
  };

  const register = async (full_name, email, password, public_key, photoUrl, adminCode, inviteToken) => {
    await api.post('/auth/register', {
      full_name,
      email,
      password,
      public_key,
      photoUrl,
      adminCode,
      inviteToken
    });
    setShowRegister(false);
  };

  const logout = async () => {
    try {
      await api.post('/auth/logout');
    } catch (e) {
      console.error('Logout API error', e);
    }
    setUser(null);
  };

  if (loading) {
    return <AppBootSkeleton />;
  }

  return (
    <AuthContext.Provider value={{ user, login, logout, register, showRegister, setShowRegister }}>
      {children}
    </AuthContext.Provider>
  );
}
