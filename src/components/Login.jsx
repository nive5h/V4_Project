import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function Login() {
  const { login, forgotPassword } = useAuth();
  const navigate = useNavigate();
  
  // View states: 'login' | 'forgot'
  const [view, setView] = useState('login');
  
  // Login Form States
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  
  // Forgot Form States
  const [resetEmail, setResetEmail] = useState('');


  // Status States
  const [status, setStatus] = useState('idle'); // 'idle' | 'authenticating' | 'success' | 'error'
  const [errorMessage, setErrorMessage] = useState('');
  const [successMessage, setSuccessMessage] = useState('');

  const handleLoginSubmit = async (e) => {
    e.preventDefault();
    if (!username.trim()) {
      setErrorMessage('Please enter your username.');
      setStatus('error');
      return;
    }
    if (!password) {
      setErrorMessage('Please enter your password.');
      setStatus('error');
      return;
    }

    setStatus('authenticating');
    setErrorMessage('');

    try {
      await login(username, password, rememberMe);
      setStatus('success');
      setTimeout(() => {
        navigate('/dashboard');
      }, 1000);
    } catch (err) {
      setErrorMessage(err.message || 'Invalid username or password.');
      setStatus('error');
    }
  };

  const handleResetSubmit = async (e) => {
    e.preventDefault();
    
    const normalizedEmail = resetEmail.trim().toLowerCase();
    
    if (!normalizedEmail) {
      setErrorMessage('Please enter your email address.');
      setStatus('error');
      return;
    }
    
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(normalizedEmail)) {
      setErrorMessage('Please enter a valid email address.');
      setStatus('error');
      return;
    }

    setStatus('authenticating');
    setErrorMessage('');
    setSuccessMessage('');

    try {
      const result = await forgotPassword(normalizedEmail);
      setSuccessMessage(result.message || 'A password reset link has been sent to your email.');
      setStatus('success');
    } catch (err) {
      setErrorMessage(err.message || 'Failed to send reset link.');
      setStatus('error');
    }
  };


  const toggleView = () => {
    setErrorMessage('');
    setSuccessMessage('');
    setStatus('idle');
    setResetEmail('');
    setView(view === 'login' ? 'forgot' : 'login');
  };

  return (
    <div className="min-h-screen w-full bg-[color:var(--page-bg)] flex items-center justify-center p-4 md:p-8 font-sans">
      
      {/* Outer Card Wrapper - Desktop Split Layout */}
      <div className="max-w-4xl w-full bg-[color:var(--page-bg)] border border-[color:var(--border-subtle)]/60 rounded-2xl shadow-[0_15px_50px_rgba(0,0,0,0.8)] overflow-hidden flex flex-col md:flex-row min-h-[600px]">
        
        {/* Left Column: Visual Brand Info (Dark navy blue gradient) */}
        <div className="hidden md:flex md:w-1/2 bg-gradient-to-b from-[color:var(--page-bg)] to-[color:var(--page-bg)] p-8 flex-col justify-between text-[color:var(--text-primary)] relative overflow-hidden border-r border-[color:var(--border-subtle)]/40">
          
          {/* Background Grid Pattern & Ambient Glows */}
          <div className="absolute inset-0 z-0 pointer-events-none opacity-[0.15] data-grid-pattern"></div>
          <div className="absolute top-1/4 left-1/4 -translate-x-1/2 -translate-y-1/2 w-72 h-72 bg-blue-500/10 rounded-full blur-[90px] pointer-events-none"></div>

          {/* Left Column Title & Brand Header */}
          <div className="relative z-10 flex items-center space-x-3">
            <div className="w-9 h-9 rounded-lg border border-blue-500/30 bg-blue-950/30 flex items-center justify-center">
              <span className="material-symbols-outlined text-blue-400 text-xl font-bold" style={{ fontVariationSettings: "'FILL' 1" }}>
                shield_lock
              </span>
            </div>
            <div className="flex items-center space-x-1.5">
              <span className="text-lg font-semibold tracking-tight text-[color:var(--text-primary)]">API</span>
              <span className="text-lg font-bold tracking-tight text-blue-500">Sentinel</span>
            </div>
          </div>

          {/* Left Column Subtitle */}
          <div className="relative z-10 mt-2">
            <p className="text-xs text-[color:var(--text-muted)] font-medium leading-relaxed">
              AI-Powered API Latency Classification <br />&amp; Attack Detection System
            </p>
          </div>

          {/* Central Security Shield Graphics */}
          <div className="relative z-10 my-6 flex items-center justify-center h-52">
            {/* Faint radar circle design in background */}
            <div className="absolute w-44 h-44 rounded-full border border-blue-500/5 flex items-center justify-center">
              <div className="w-36 h-36 rounded-full border border-blue-500/10 flex items-center justify-center">
                <div className="w-28 h-28 rounded-full border border-blue-500/20 flex items-center justify-center"></div>
              </div>
            </div>

            {/* Glowing Center Shield container */}
            <div className="w-28 h-28 rounded-full border border-blue-500/30 bg-blue-950/20 flex items-center justify-center shadow-[0_0_40px_rgba(59,130,246,0.25)] relative transition-transform duration-500 hover:scale-105">
              <div className="absolute inset-0 rounded-full border border-blue-400/10 animate-ping opacity-20"></div>
              <span className="material-symbols-outlined text-blue-400 text-5xl" style={{ fontVariationSettings: "'FILL' 0" }}>
                shield
              </span>
              <span className="material-symbols-outlined absolute text-blue-400 text-xl font-bold" style={{ fontVariationSettings: "'FILL' 1" }}>
                lock
              </span>
            </div>
          </div>

          {/* Bottom Capabilities Row */}
          <div className="relative z-10 border-t border-[color:var(--border-subtle)]/60 pt-6">
            <div className="grid grid-cols-4 gap-2 text-center">
              
              {/* 1. Latency Monitoring */}
              <div className="flex flex-col items-center">
                <span className="material-symbols-outlined text-blue-500 text-xl mb-1">speed</span>
                <span className="text-[9px] text-[color:var(--text-muted)] font-semibold leading-tight">Latency<br />Monitoring</span>
              </div>

              {/* 2. Attack Detection */}
              <div className="flex flex-col items-center">
                <span className="material-symbols-outlined text-blue-500 text-xl mb-1">target</span>
                <span className="text-[9px] text-[color:var(--text-muted)] font-semibold leading-tight">Attack<br />Detection</span>
              </div>

              {/* 3. AI-Based Classification */}
              <div className="flex flex-col items-center">
                <span className="material-symbols-outlined text-blue-500 text-xl mb-1">psychology</span>
                <span className="text-[9px] text-[color:var(--text-muted)] font-semibold leading-tight">AI-Based<br />Classification</span>
              </div>

              {/* 4. Intelligent Recommendations */}
              <div className="flex flex-col items-center">
                <span className="material-symbols-outlined text-blue-500 text-xl mb-1">bar_chart</span>
                <span className="text-[9px] text-[color:var(--text-muted)] font-semibold leading-tight">Intelligent<br />Recommendations</span>
              </div>
            </div>
          </div>

        </div>

        {/* Right Column: Authentication Form (Deep black/dark slate background) */}
        <div className="w-full md:w-1/2 bg-[color:var(--page-bg)] p-8 md:p-12 flex flex-col justify-between">
          
          <div className="my-auto space-y-6">
            
            {view === 'login' ? (
              // Login View
              <>
                <div className="flex flex-col items-center mb-2">
                  <div className="w-16 h-16 rounded-full border border-blue-500/20 bg-blue-950/15 flex items-center justify-center shadow-[0_0_20px_rgba(59,130,246,0.1)]">
                    <span className="material-symbols-outlined text-blue-500 text-3xl">person</span>
                  </div>
                  <h2 className="text-xl font-bold text-[color:var(--text-primary)] tracking-tight mt-3">Admin Login</h2>
                  <p className="text-xs text-[color:var(--text-muted)] mt-1">Sign in to access your admin dashboard</p>
                </div>

                {status === 'error' && (
                  <div className="bg-red-500/10 border border-red-500/30 text-red-400 rounded-lg p-3 flex items-start space-x-2 text-xs animate-shake">
                    <span className="material-symbols-outlined text-sm mt-0.5">error</span>
                    <span>{errorMessage}</span>
                  </div>
                )}

                <form onSubmit={handleLoginSubmit} className="space-y-4">
                  
                  {/* Username Input */}
                  <div className="space-y-1.5">
                    <label className="text-[11px] font-semibold text-[color:var(--text-muted)]" htmlFor="username">
                      Username
                    </label>
                    <div className="relative">
                      <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-[color:var(--text-muted)] text-lg">
                        person
                      </span>
                      <input 
                        className="w-full bg-[color:var(--page-bg-alt)] border border-[color:var(--border-strong)] focus:border-blue-500 focus:ring-1 focus:ring-blue-500 rounded-lg py-2.5 pl-10 pr-4 text-[color:var(--text-primary)] text-sm transition-all outline-none placeholder:text-[color:var(--text-muted)]"
                        id="username" 
                        placeholder="Enter your username" 
                        type="text"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        disabled={status === 'authenticating' || status === 'success'}
                        autoComplete="username"
                      />
                    </div>
                  </div>

                  {/* Password Input */}
                  <div className="space-y-1.5">
                    <label className="text-[11px] font-semibold text-[color:var(--text-muted)]" htmlFor="password">
                      Password
                    </label>
                    <div className="relative">
                      <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-[color:var(--text-muted)] text-lg">
                        lock
                      </span>
                      <input 
                        className="w-full bg-[color:var(--page-bg-alt)] border border-[color:var(--border-strong)] focus:border-blue-500 focus:ring-1 focus:ring-blue-500 rounded-lg py-2.5 pl-10 pr-10 text-[color:var(--text-primary)] text-sm transition-all outline-none placeholder:text-[color:var(--text-muted)]"
                        id="password" 
                        placeholder="Enter your password" 
                        type={showPassword ? 'text' : 'password'}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        disabled={status === 'authenticating' || status === 'success'}
                        autoComplete="current-password"
                      />
                      <button 
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-[color:var(--text-muted)] hover:text-[color:var(--text-primary)] transition-colors"
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                      >
                        <span className="material-symbols-outlined text-[18px]">
                          {showPassword ? 'visibility_off' : 'visibility'}
                        </span>
                      </button>
                    </div>
                  </div>

                  {/* Remember me & Forgot Password */}
                  <div className="flex items-center justify-between text-xs py-1">
                    <label className="flex items-center space-x-2 text-[color:var(--text-muted)] cursor-pointer select-none">
                      <input 
                        className="w-4 h-4 rounded border-[color:var(--border-strong)] bg-[color:var(--page-bg-alt)] text-blue-500 focus:ring-blue-500 cursor-pointer"
                        type="checkbox"
                        checked={rememberMe}
                        onChange={(e) => setRememberMe(e.target.checked)}
                        disabled={status === 'authenticating' || status === 'success'}
                      />
                      <span>Remember me</span>
                    </label>
                    <span 
                      onClick={toggleView}
                      className="text-blue-500 hover:underline cursor-pointer font-medium"
                    >
                      Forgot Password?
                    </span>
                  </div>

                  {/* Sign In Button */}
                  <button 
                    className={`w-full bg-blue-600 hover:bg-blue-700 text-[color:var(--text-primary)] font-semibold py-2.5 rounded-lg flex items-center justify-center space-x-2 transition-all transform active:scale-[0.98] mt-4 shadow-md ${
                      status === 'authenticating' || status === 'success'
                        ? 'opacity-80 cursor-not-allowed'
                        : ''
                    }`}
                    type="submit"
                    disabled={status === 'authenticating' || status === 'success'}
                  >
                    {status === 'authenticating' ? (
                      <>
                        <span className="material-symbols-outlined animate-spin text-sm">sync</span>
                        <span>Signing In...</span>
                      </>
                    ) : status === 'success' ? (
                      <>
                        <span className="material-symbols-outlined text-sm">check_circle</span>
                        <span>Access Granted</span>
                      </>
                    ) : (
                      <>
                        <span>Sign In</span>
                        <span className="material-symbols-outlined text-sm font-bold">arrow_forward</span>
                      </>
                    )}
                  </button>
                </form>
              </>
            ) : (
              // Forgot Password View (Email-only)
              <>
                <div className="flex flex-col items-center mb-2">
                  <div className="w-16 h-16 rounded-full border border-blue-500/20 bg-blue-950/15 flex items-center justify-center shadow-[0_0_20px_rgba(59,130,246,0.1)]">
                    <span className="material-symbols-outlined text-blue-500 text-3xl">mail</span>
                  </div>
                  <h2 className="text-xl font-bold text-[color:var(--text-primary)] tracking-tight mt-3">Forgot Password</h2>
                  <p className="text-xs text-[color:var(--text-muted)] mt-1">Enter your admin email to receive a password reset link</p>
                </div>

                {status === 'error' && (
                  <div className="bg-red-500/10 border border-red-500/30 text-red-400 rounded-lg p-3 flex items-start space-x-2 text-xs animate-shake">
                    <span className="material-symbols-outlined text-sm mt-0.5">error</span>
                    <span>{errorMessage}</span>
                  </div>
                )}

                {status === 'success' && successMessage && (
                  <div className="bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 rounded-lg p-3 flex items-start space-x-2 text-xs">
                    <span className="material-symbols-outlined text-sm mt-0.5">check_circle</span>
                    <span>{successMessage}</span>
                  </div>
                )}

                <form onSubmit={handleResetSubmit} className="space-y-4">
                  
                  {/* Email Address */}
                  <div className="space-y-1.5">
                    <label className="text-[11px] font-semibold text-[color:var(--text-muted)]" htmlFor="reset-email">
                      Email Address
                    </label>
                    <div className="relative">
                      <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-[color:var(--text-muted)] text-lg">
                        mail
                      </span>
                      <input 
                        className="w-full bg-[color:var(--page-bg-alt)] border border-[color:var(--border-strong)] focus:border-blue-500 focus:ring-1 focus:ring-blue-500 rounded-lg py-2.5 pl-10 pr-4 text-[color:var(--text-primary)] text-sm transition-all outline-none placeholder:text-[color:var(--text-muted)]"
                        id="reset-email" 
                        placeholder="niveshns05@gmail.com" 
                        type="email"
                        value={resetEmail}
                        onChange={(e) => setResetEmail(e.target.value)}
                        disabled={status === 'authenticating' || status === 'success'}
                        autoComplete="email"
                      />
                    </div>
                  </div>

                  {/* Send Reset Button */}
                  <button 
                    className={`w-full bg-blue-600 hover:bg-blue-700 text-[color:var(--text-primary)] font-semibold py-2.5 rounded-lg flex items-center justify-center space-x-2 transition-all transform active:scale-[0.98] mt-4 shadow-md ${
                      status === 'authenticating' || status === 'success'
                        ? 'opacity-80 cursor-not-allowed'
                        : ''
                    }`}
                    type="submit"
                    disabled={status === 'authenticating' || status === 'success'}
                  >
                    {status === 'authenticating' ? (
                      <>
                        <span className="material-symbols-outlined animate-spin text-sm">sync</span>
                        <span>Sending Link...</span>
                      </>
                    ) : (
                      <>
                        <span className="material-symbols-outlined text-sm">send</span>
                        <span>Send Reset Link</span>
                      </>
                    )}
                  </button>
                  
                  {/* Back to Login Link */}
                  <div className="text-center mt-2">
                    <span 
                      onClick={toggleView}
                      className="text-xs text-blue-500 hover:underline cursor-pointer font-medium"
                    >
                      Back to Sign In
                    </span>
                  </div>

                </form>
              </>
            )}


          </div>

          {/* Footer Copyright */}
          <footer className="mt-8 text-center text-[10px] text-[color:var(--text-muted)]">
            &copy; 2026 API Sentinel. All rights reserved.
          </footer>
        </div>

      </div>
    </div>
  );
}
