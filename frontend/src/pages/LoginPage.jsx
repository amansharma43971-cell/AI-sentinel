import React, { useEffect, useState } from 'react';
import { Navigate, useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import { ArrowRight, Eye, EyeOff, Loader2, Lock, Mail, Shield, User } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { api } from '../services/api';
import { CyberIllustration } from '../components/ui/CyberIllustration';
import { EASE_PREMIUM } from '../animations/motion';

export function LoginPage() {
  const { isAuthenticated, login, register } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [mode, setMode] = useState('login');
  const [identifier, setIdentifier] = useState('');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [remember, setRemember] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [allowRegistration, setAllowRegistration] = useState(false);

  useEffect(() => {
    api
      .getAuthConfig()
      .then((cfg) => setAllowRegistration(Boolean(cfg.allow_public_registration)))
      .catch(() => setAllowRegistration(false));
  }, []);

  if (isAuthenticated) {
    return <Navigate to="/" replace />;
  }

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    if (!identifier.trim() || password.length < 4) {
      setError('Please enter your analyst username and password.');
      return;
    }
    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(identifier.trim(), password, remember);
        showToast('Session authenticated. Welcome to AI Sentinel.', 'success');
      } else {
        if (identifier.trim().length < 3) {
          setError('Username must be at least 3 characters.');
          setSubmitting(false);
          return;
        }
        if (!email.includes('@')) {
          setError('Please provide a valid email address.');
          setSubmitting(false);
          return;
        }
        if (password.length < 8) {
          setError('Password must be at least 8 characters with A-Z, a-z, 0-9, and a symbol.');
          setSubmitting(false);
          return;
        }
        await register({
          username: identifier.trim(),
          email: email.trim(),
          full_name: fullName.trim() || 'SOC Analyst',
          password,
        });
        showToast('Account created and authenticated.', 'success');
      }
      navigate('/', { replace: true });
    } catch (err) {
      setError(err.message || 'Authentication failed. Check your credentials.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-midnight sentinel-grid-bg flex items-center justify-center p-4 sm:p-8 relative overflow-hidden">
      {/* Soft ambient orbs */}
      <div className="pointer-events-none fixed -top-32 -left-24 w-[480px] h-[480px] rounded-full bg-cyber-cyan/8 blur-[120px]" />
      <div className="pointer-events-none fixed -bottom-32 -right-24 w-[480px] h-[480px] rounded-full bg-cyber-violet/8 blur-[120px]" />

      <div className="relative z-10 w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
        {/* Left Futuristic Showcase */}
        <motion.div
          initial={{ opacity: 0, x: -18 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.55, ease: EASE_PREMIUM }}
          className="hidden lg:flex lg:col-span-7 flex-col justify-between gap-6 pr-4"
        >
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-cyber-cyan/12 border border-cyber-cyan/40 flex items-center justify-center text-cyber-cyan shadow-[0_0_24px_-4px_rgba(0,217,255,0.65)]">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="text-base font-semibold tracking-wide text-ink-primary">AI SENTINEL</div>
              <div className="text-[10px] font-mono uppercase tracking-[0.22em] text-cyber-cyan">
                Autonomous Cyber Defense
              </div>
            </div>
          </div>

          <div className="space-y-3">
            <h1 className="text-4xl xl:text-[44px] font-semibold tracking-tight leading-[1.12] text-ink-primary">
              Intelligence That{' '}
              <span className="bg-gradient-to-r from-cyber-cyan via-cyber-blue to-cyber-violet bg-clip-text text-transparent">
                Protects.
              </span>
            </h1>
            <p className="text-sm text-ink-secondary max-w-md leading-relaxed">
              Enterprise-grade network security monitoring powered by Random Forest classification,
              Isolation Forest anomaly detection, and real-time flow telemetry.
            </p>
          </div>

          <CyberIllustration />

          <div className="grid grid-cols-3 gap-3 max-w-md pt-2">
            {[
              ['Real Scapy', 'Packet metadata only'],
              ['Zero Leakage', 'Train-only preprocessing'],
              ['No Demo Data', 'Real DB & real ML metrics'],
            ].map(([title, desc]) => (
              <div key={title} className="rounded-xl bg-surface/60 border border-line px-3 py-2.5">
                <div className="text-[11px] font-medium text-ink-primary">{title}</div>
                <div className="text-[10px] text-ink-muted mt-0.5">{desc}</div>
              </div>
            ))}
          </div>
        </motion.div>

        {/* Right Login Glass Card */}
        <motion.div
          initial={{ opacity: 0, y: 18 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, ease: EASE_PREMIUM, delay: 0.08 }}
          className="lg:col-span-5 w-full max-w-md mx-auto"
        >
          {/* Mobile brand header */}
          <div className="flex lg:hidden items-center justify-center gap-3 mb-6">
            <div className="w-9 h-9 rounded-xl bg-cyber-cyan/12 border border-cyber-cyan/40 flex items-center justify-center text-cyber-cyan">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-wide text-ink-primary">AI SENTINEL</div>
              <div className="text-[10px] font-mono uppercase tracking-[0.2em] text-cyber-cyan">
                Intelligence That Protects.
              </div>
            </div>
          </div>

          <div className="glass-panel rounded-2xl p-7 sm:p-8 border-line-strong relative overflow-hidden">
            <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-cyber-cyan/50 to-transparent" />

            <div className="mb-6">
              <h2 className="text-xl font-semibold text-ink-primary tracking-tight">
                {mode === 'login' ? 'Welcome back' : 'Create analyst account'}
              </h2>
              <p className="text-xs text-ink-muted mt-1">
                {mode === 'login'
                  ? 'Sign in to access the AI Sentinel command center.'
                  : 'Register a new account for threat monitoring and triage.'}
              </p>
            </div>

            {/* Segmented Mode Tabs */}
            {allowRegistration && (
              <div className="relative grid grid-cols-2 p-1 rounded-xl bg-midnight/70 border border-line mb-6">
                {['login', 'register'].map((m) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => {
                      setMode(m);
                      setError('');
                    }}
                    className={`relative z-10 py-2 text-xs font-medium rounded-lg transition-colors ${
                      mode === m ? 'text-ink-primary' : 'text-ink-muted hover:text-ink-secondary'
                    }`}
                  >
                    {mode === m && (
                      <motion.span
                        layoutId="loginModePill"
                        transition={{ type: 'spring', stiffness: 450, damping: 35 }}
                        className="absolute inset-0 rounded-lg bg-surface-elevated border border-line-strong -z-10"
                      />
                    )}
                    {m === 'login' ? 'Sign In' : 'Register'}
                  </button>
                ))}
              </div>
            )}
            {!allowRegistration && (
              <div className="mb-5 px-3.5 py-2.5 rounded-xl bg-surface-elevated/70 border border-line text-[11px] text-ink-muted">
                Public registration is disabled. Contact your administrator to create an account.
              </div>
            )}

            <AnimatePresence mode="wait">
              {error && (
                <motion.div
                  key="auth-error"
                  initial={{ opacity: 0, y: -6, height: 0 }}
                  animate={{ opacity: 1, y: 0, height: 'auto' }}
                  exit={{ opacity: 0, y: -6, height: 0 }}
                  className="mb-4 px-3.5 py-2.5 rounded-xl bg-rose-500/12 border border-rose-500/35 text-xs text-rose-300"
                >
                  {error}
                </motion.div>
              )}
            </AnimatePresence>

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-ink-secondary mb-1.5">
                  {mode === 'login' ? 'Username or Email' : 'Username'}
                </label>
                <div className="relative">
                  <User className="w-4 h-4 text-ink-muted absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    required
                    minLength={mode === 'register' ? 3 : 2}
                    value={identifier}
                    onChange={(e) => setIdentifier(e.target.value)}
                    placeholder={mode === 'login' ? 'admin or email' : 'Choose username (3+ chars)'}
                    autoComplete="username"
                    className="soc-input pl-10"
                  />
                </div>
              </div>

              <AnimatePresence initial={false}>
                {mode === 'register' && (
                  <motion.div
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: 'auto' }}
                    exit={{ opacity: 0, height: 0 }}
                    className="space-y-4 overflow-hidden"
                  >
                    <div>
                      <label className="block text-xs font-medium text-ink-secondary mb-1.5">
                        Full Name
                      </label>
                      <input
                        type="text"
                        value={fullName}
                        onChange={(e) => setFullName(e.target.value)}
                        placeholder="SOC Analyst"
                        className="soc-input"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-ink-secondary mb-1.5">
                        Email Address
                      </label>
                      <div className="relative">
                        <Mail className="w-4 h-4 text-ink-muted absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          type="email"
                          required
                          value={email}
                          onChange={(e) => setEmail(e.target.value)}
                          placeholder="analyst@aisentinel.local"
                          autoComplete="email"
                          className="soc-input pl-10"
                        />
                      </div>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>

              <div>
                <label className="block text-xs font-medium text-ink-secondary mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-ink-muted absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={mode === 'register' ? 8 : 4}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={mode === 'register' ? '8+ chars: A-Z, a-z, 0-9, symbol' : 'Enter password'}
                    autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                    className="soc-input pl-10 pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((s) => !s)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 p-1 text-ink-muted hover:text-ink-primary transition-colors"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {mode === 'login' && (
                <div className="flex items-center justify-between text-xs pt-0.5">
                  <label className="inline-flex items-center gap-2 text-ink-secondary cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={remember}
                      onChange={(e) => setRemember(e.target.checked)}
                      className="rounded border-line-strong bg-midnight accent-cyber-cyan w-3.5 h-3.5"
                    />
                    Remember me
                  </label>
                  <span className="text-[11px] font-mono text-ink-muted">JWT · Argon2id</span>
                </div>
              )}

              {mode === 'register' && (
                <p className="text-[11px] text-ink-muted -mt-1">
                  Requires 8+ chars with uppercase, lowercase, number, and symbol.
                </p>
              )}

              <motion.button
                type="submit"
                disabled={submitting}
                whileTap={{ scale: 0.985 }}
                className="btn-primary w-full py-3 mt-2 font-semibold"
              >
                {submitting ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>{mode === 'login' ? 'Authenticating...' : 'Creating account...'}</span>
                  </>
                ) : (
                  <>
                    <span>{mode === 'login' ? 'Sign In' : 'Create Account'}</span>
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </motion.button>
            </form>

            {allowRegistration && (
              <p className="text-xs text-ink-secondary mt-5 text-center">
                {mode === 'login' ? (
                  <>
                    New to AI Sentinel?{' '}
                    <button
                      type="button"
                      onClick={() => {
                        setMode('register');
                        setError('');
                      }}
                      className="text-cyber-cyan hover:underline font-medium"
                    >
                      Register an account
                    </button>
                  </>
                ) : (
                  <>
                    Already have an account?{' '}
                    <button
                      type="button"
                      onClick={() => {
                        setMode('login');
                        setError('');
                      }}
                      className="text-cyber-cyan hover:underline font-medium"
                    >
                      Sign in
                    </button>
                  </>
                )}
              </p>
            )}

            <p className="text-[11px] text-ink-muted mt-4 text-center leading-relaxed">
              {allowRegistration ? (
                <>New self-registered accounts are assigned the <code className="font-mono text-ink-secondary">analyst</code> role.</>
              ) : (
                <>Credentials are configured via <code className="font-mono text-ink-secondary">backend/.env</code>.</>
              )}{' '}
              Unauthorized network scanning is strictly disabled.
            </p>
          </div>
        </motion.div>
      </div>
    </div>
  );
}
