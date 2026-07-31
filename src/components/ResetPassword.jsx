import React, { useState, useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function ResetPassword() {
  const { confirmResetPassword } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const token = searchParams.get('token');

  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [status, setStatus] = useState('idle'); // 'idle' | 'submitting' | 'success' | 'error'
  const [errorMessage, setErrorMessage] = useState('');
  const [successMessage, setSuccessMessage] = useState('');

  useEffect(() => {
    if (!token) {
      setErrorMessage('Missing or invalid password reset token. Please request a new link.');
      setStatus('error');
    }
  }, [token]);

  const handleSubmit = async (e) => {
    e.preventDefault();

    if (!token) {
      setErrorMessage('Invalid reset token.');
      setStatus('error');
      return;
    }

    if (!newPassword) {
      setErrorMessage('Please enter a new password.');
      setStatus('error');
      return;
    }

    // Strength checks:
    const hasCapital = /[A-Z]/.test(newPassword);
    const hasNumeric = /\d/.test(newPassword);
    const hasSpecial = /[^A-Za-z0-9]/.test(newPassword);

    if (newPassword.length < 8 || !hasCapital || !hasNumeric || !hasSpecial) {
      setErrorMessage(
        'Password must be at least 8 characters long and contain at least one capital letter, one numeric digit, and one special symbol.'
      );
      setStatus('error');
      return;
    }

    if (newPassword !== confirmPassword) {
      setErrorMessage('Passwords do not match.');
      setStatus('error');
      return;
    }

    setStatus('submitting');
    setErrorMessage('');
    setSuccessMessage('');

    try {
      await confirmResetPassword(token, newPassword);
      setSuccessMessage('Password reset successful! Redirecting you to login...');
      setStatus('success');
      setTimeout(() => {
        navigate('/login');
      }, 3000);
    } catch (err) {
      setErrorMessage(err.message || 'Failed to reset password.');
      setStatus('error');
    }
  };

  return (
    <div className="min-h-screen w-full bg-[color:var(--page-bg)] flex items-center justify-center p-4 md:p-8 font-sans">
      <div className="max-w-md w-full bg-[color:var(--page-bg)] border border-[color:var(--border-subtle)]/60 rounded-2xl shadow-[0_15px_50px_rgba(0,0,0,0.8)] p-8 md:p-10 flex flex-col justify-between relative overflow-hidden">
        
        {/* Background Grid Pattern & Ambient Glows */}
        <div className="absolute inset-0 z-0 pointer-events-none opacity-[0.15] data-grid-pattern"></div>
        <div className="absolute top-1/4 left-1/4 -translate-x-1/2 -translate-y-1/2 w-64 h-64 bg-blue-500/10 rounded-full blur-[90px] pointer-events-none"></div>

        <div className="relative z-10 space-y-6">
          <div className="flex flex-col items-center mb-2">
            <div className="w-16 h-16 rounded-full border border-blue-500/20 bg-blue-950/15 flex items-center justify-center shadow-[0_0_20px_rgba(59,130,246,0.1)]">
              <span className="material-symbols-outlined text-blue-500 text-3xl">lock_reset</span>
            </div>
            <h2 className="text-xl font-bold text-[color:var(--text-primary)] tracking-tight mt-3">Reset Password</h2>
            <p className="text-xs text-[color:var(--text-muted)] mt-1">Enter your new secure password</p>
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

          <form onSubmit={handleSubmit} className="space-y-4">
            
            {/* New Password Input */}
            <div className="space-y-1.5">
              <label className="text-[11px] font-semibold text-[color:var(--text-muted)]" htmlFor="new-password">
                New Password
              </label>
              <div className="relative">
                <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-[color:var(--text-muted)] text-lg">
                  lock
                </span>
                <input 
                  className="w-full bg-[color:var(--page-bg-alt)] border border-[color:var(--border-strong)] focus:border-blue-500 focus:ring-1 focus:ring-blue-500 rounded-lg py-2.5 pl-10 pr-10 text-[color:var(--text-primary)] text-sm transition-all outline-none placeholder:text-[color:var(--text-muted)]"
                  id="new-password" 
                  placeholder="At least 8 characters" 
                  type={showPassword ? 'text' : 'password'}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  disabled={!token || status === 'submitting' || status === 'success'}
                  autoComplete="new-password"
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

            {/* Confirm Password Input */}
            <div className="space-y-1.5">
              <label className="text-[11px] font-semibold text-[color:var(--text-muted)]" htmlFor="confirm-password">
                Confirm Password
              </label>
              <div className="relative">
                <span className="material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-[color:var(--text-muted)] text-lg">
                  lock
                </span>
                <input 
                  className="w-full bg-[color:var(--page-bg-alt)] border border-[color:var(--border-strong)] focus:border-blue-500 focus:ring-1 focus:ring-blue-500 rounded-lg py-2.5 pl-10 pr-4 text-[color:var(--text-primary)] text-sm transition-all outline-none placeholder:text-[color:var(--text-muted)]"
                  id="confirm-password" 
                  placeholder="Repeat new password" 
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  disabled={!token || status === 'submitting' || status === 'success'}
                  autoComplete="new-password"
                />
              </div>
            </div>

            {/* Password Requirements Help Panel */}
            <div className="p-3 bg-[color:var(--page-bg-alt)]/60 border border-[color:var(--border-subtle)]/40 rounded-lg space-y-1 text-[10px] text-[color:var(--text-muted)]">
              <span className="font-semibold block mb-0.5">Password requirements:</span>
              <div className="flex items-center space-x-1.5">
                <span className={`material-symbols-outlined text-[12px] ${newPassword.length >= 8 ? 'text-emerald-500' : ''}`}>
                  {newPassword.length >= 8 ? 'check_circle' : 'circle'}
                </span>
                <span>Minimum 8 characters</span>
              </div>
              <div className="flex items-center space-x-1.5">
                <span className={`material-symbols-outlined text-[12px] ${/[A-Z]/.test(newPassword) ? 'text-emerald-500' : ''}`}>
                  {/[A-Z]/.test(newPassword) ? 'check_circle' : 'circle'}
                </span>
                <span>At least one uppercase letter (A-Z)</span>
              </div>
              <div className="flex items-center space-x-1.5">
                <span className={`material-symbols-outlined text-[12px] ${/\d/.test(newPassword) ? 'text-emerald-500' : ''}`}>
                  {/\d/.test(newPassword) ? 'check_circle' : 'circle'}
                </span>
                <span>At least one number (0-9)</span>
              </div>
              <div className="flex items-center space-x-1.5">
                <span className={`material-symbols-outlined text-[12px] ${/[^A-Za-z0-9]/.test(newPassword) ? 'text-emerald-500' : ''}`}>
                  {/[^A-Za-z0-9]/.test(newPassword) ? 'check_circle' : 'circle'}
                </span>
                <span>At least one special character</span>
              </div>
            </div>

            {/* Reset Password Button */}
            <button 
              className={`w-full bg-blue-600 hover:bg-blue-700 text-[color:var(--text-primary)] font-semibold py-2.5 rounded-lg flex items-center justify-center space-x-2 transition-all transform active:scale-[0.98] mt-4 shadow-md ${
                !token || status === 'submitting' || status === 'success'
                  ? 'opacity-80 cursor-not-allowed'
                  : ''
              }`}
              type="submit"
              disabled={!token || status === 'submitting' || status === 'success'}
            >
              {status === 'submitting' ? (
                <>
                  <span className="material-symbols-outlined animate-spin text-sm">sync</span>
                  <span>Resetting Password...</span>
                </>
              ) : status === 'success' ? (
                <>
                  <span className="material-symbols-outlined text-sm">check_circle</span>
                  <span>Password Reset Completed</span>
                </>
              ) : (
                <>
                  <span>Save Password</span>
                  <span className="material-symbols-outlined text-sm font-bold">save</span>
                </>
              )}
            </button>
          </form>

          <div className="text-center mt-2">
            <span 
              onClick={() => navigate('/login')}
              className="text-xs text-blue-500 hover:underline cursor-pointer font-medium"
            >
              Back to login
            </span>
          </div>
        </div>

        {/* Footer Copyright */}
        <footer className="mt-8 text-center text-[10px] text-[color:var(--text-muted)]">
          &copy; 2026 API Sentinel. All rights reserved.
        </footer>
      </div>
    </div>
  );
}
