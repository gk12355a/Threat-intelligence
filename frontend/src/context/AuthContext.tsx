import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  api,
  AUTH_EXPIRED_EVENT,
  LEARNER_MODE_KEY,
  recordUiAction,
  TOKEN_STORAGE_KEY,
  USER_STORAGE_KEY,
} from '../lib/api';
import type { AuthResponse, User, UserRole } from '../lib/types';
import { useToast } from '../components/Toast';

interface RegisterInput {
  username: string;
  email: string;
  password: string;
  displayName?: string;
}

interface AuthContextValue {
  user: User | null;
  token: string | null;
  isLoading: boolean;
  learnerMode: boolean;
  toggleLearnerMode: () => void;
  login: (identifier: string, password: string) => Promise<User>;
  register: (payload: RegisterInput) => Promise<User>;
  logout: () => Promise<void>;
  refreshMe: () => Promise<User | null>;
  applySession: (token: string, user?: User) => void;
  hasRole: (...roles: UserRole[]) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function readStoredUser(): User | null {
  try {
    const raw = localStorage.getItem(USER_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as User) : null;
  } catch {
    return null;
  }
}

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const toast = useToast();
  const [token, setToken] = useState<string | null>(() => localStorage.getItem(TOKEN_STORAGE_KEY));
  const [user, setUser] = useState<User | null>(() => readStoredUser());
  const [isLoading, setIsLoading] = useState<boolean>(Boolean(localStorage.getItem(TOKEN_STORAGE_KEY)));
  const [learnerMode, setLearnerMode] = useState<boolean>(() => {
    const stored = localStorage.getItem(LEARNER_MODE_KEY);
    return stored === null ? true : stored === 'true';
  });

  const clearSession = useCallback(() => {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    localStorage.removeItem(USER_STORAGE_KEY);
    setToken(null);
    setUser(null);
  }, []);

  const applySession = useCallback((newToken: string, newUser?: User) => {
    localStorage.setItem(TOKEN_STORAGE_KEY, newToken);
    setToken(newToken);
    if (newUser) {
      localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(newUser));
      setUser(newUser);
    }
  }, []);

  const refreshMe = useCallback(async (): Promise<User | null> => {
    const currentToken = localStorage.getItem(TOKEN_STORAGE_KEY);
    if (!currentToken) {
      clearSession();
      setIsLoading(false);
      return null;
    }
    try {
      const { data } = await api.get<User>('/auth/me');
      localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(data));
      setUser(data);
      return data;
    } catch {
      return null;
    } finally {
      setIsLoading(false);
    }
  }, [clearSession]);

  useEffect(() => {
    if (token) {
      void refreshMe();
    } else {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    const onExpired = (ev: Event) => {
      const detail = (ev as CustomEvent<{ message?: string }>).detail;
      clearSession();
      toast.warning(
        detail?.message || 'Phiên đăng nhập đã hết hạn hoặc bị thu hồi',
        'Phiên kết thúc'
      );
      if (window.location.pathname !== '/login') {
        window.history.replaceState(null, '', '/login');
        window.dispatchEvent(new PopStateEvent('popstate'));
      }
    };
    window.addEventListener(AUTH_EXPIRED_EVENT, onExpired);
    return () => window.removeEventListener(AUTH_EXPIRED_EVENT, onExpired);
  }, [clearSession, toast]);

  const toggleLearnerMode = useCallback(() => {
    setLearnerMode((prev) => {
      const next = !prev;
      localStorage.setItem(LEARNER_MODE_KEY, String(next));
      recordUiAction(`Learner Mode -> ${next ? 'ON' : 'OFF'}`);
      return next;
    });
  }, []);

  const login = useCallback(
    async (identifier: string, password: string): Promise<User> => {
      const { data } = await api.post<AuthResponse>('/auth/login', {
        identifier: identifier.trim(),
        password,
      });
      applySession(data.token, data.user);
      recordUiAction(`Login succeeded (${data.user.role})`);
      return data.user;
    },
    [applySession]
  );

  const register = useCallback(
    async (payload: RegisterInput): Promise<User> => {
      const { data } = await api.post<AuthResponse>('/auth/register', payload);
      applySession(data.token, data.user);
      recordUiAction('Register succeeded');
      return data.user;
    },
    [applySession]
  );

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout');
    } catch {
      // Clear local session regardless
    } finally {
      clearSession();
      recordUiAction('Logout');
    }
  }, [clearSession]);

  const hasRole = useCallback(
    (...roles: UserRole[]) => Boolean(user && roles.includes(user.role)),
    [user]
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isLoading,
        learnerMode,
        toggleLearnerMode,
        login,
        register,
        logout,
        refreshMe,
        applySession,
        hasRole,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
