import React from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import { Loader2, Shield } from 'lucide-react';

export function ProtectedRoute({ children }) {
  const { isAuthenticated, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="min-h-screen bg-midnight sentinel-grid-bg flex flex-col items-center justify-center gap-4">
        <div className="w-12 h-12 rounded-2xl bg-cyber-cyan/12 border border-cyber-cyan/35 flex items-center justify-center text-cyber-cyan">
          <Shield className="w-6 h-6" />
        </div>
        <div className="flex items-center gap-2 text-xs text-ink-secondary font-mono">
          <Loader2 className="w-3.5 h-3.5 animate-spin text-cyber-cyan" />
          VERIFYING SECURE SESSION...
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  return children;
}
