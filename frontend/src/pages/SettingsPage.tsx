import React, { useState, useEffect, useRef } from 'react';
import { useAuth } from '../context/AuthContext';
import {
  api,
  BackendHealth,
  LocalBackupEntry,
  SandboxDiagnostics,
  SystemCapabilities,
} from '../services/api';
import type { BackendSupervisorStatus, UpdateStatus } from '../types/electron';

const PREFS_STORAGE_KEY = 'redmercury_ui_preferences';
const APP_VERSION = '0.0.1';
const GITHUB_RELEASES_API = 'https://api.github.com/repos/Dhineshkumardhina/Red-Mercury/releases/latest';

interface WebReleaseInfo {
  version: string;
  title: string;
  notes: string;
  url: string;
  publishedAt?: string;
}

function isNewerVersion(latest: string, current: string): boolean {
  const clean = (v: string) => v.replace(/^v/i, '').split('-')[0].split('.').map(n => parseInt(n, 10) || 0);
  const a = clean(latest);
  const b = clean(current);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = (a[i] || 0) - (b[i] || 0);
    if (diff > 0) return true;
    if (diff < 0) return false;
  }
  return false;
}

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();

  // Policy toggles
  const [zeroSecrets, setZeroSecrets] = useState(true);
  const [autoMergeSafe, setAutoMergeSafe] = useState(true);
  const [strictAstTaint, setStrictAstTaint] = useState(true);
  const [sandboxTimeout, setSandboxTimeout] = useState('120');
  const [notifyOnCritical, setNotifyOnCritical] = useState(true);

  // Backend Health, Capabilities, Backup & Desktop Supervisor Telemetry
  const [healthData, setHealthData] = useState<BackendHealth | null>(null);
  const [capabilitiesData, setCapabilitiesData] = useState<SystemCapabilities | null>(null);
  const [sandboxDiag, setSandboxDiag] = useState<SandboxDiagnostics | null>(null);
  const [isBuildingWorkerImage, setIsBuildingWorkerImage] = useState(false);
  const [sandboxNotice, setSandboxNotice] = useState<string | null>(null);
  const [backups, setBackups] = useState<LocalBackupEntry[]>([]);
  const [backupsSupported, setBackupsSupported] = useState(true);
  const [isBackupBusy, setIsBackupBusy] = useState(false);
  const [backupNotice, setBackupNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const restoreFileInputRef = useRef<HTMLInputElement | null>(null);
  const [desktopStatus, setDesktopStatus] = useState<BackendSupervisorStatus | null>(null);
  const [updateStatus, setUpdateStatus] = useState<UpdateStatus | null>(null);
  const [webRelease, setWebRelease] = useState<WebReleaseInfo | null>(null);
  const [isCheckingUpdates, setIsCheckingUpdates] = useState(false);
  const [updateActionMsg, setUpdateActionMsg] = useState<string | null>(null);
  const [isRestartingEngine, setIsRestartingEngine] = useState(false);
  const [savedToast, setSavedToast] = useState(false);

  const refreshBackupsList = async () => {
    try {
      const res = await api.getBackups();
      setBackupsSupported(Boolean(res?.supported));
      setBackups(Array.isArray(res?.backups) ? res.backups : []);
    } catch {
      // Ignore if unauthenticated or endpoint unavailable
    }
  };

  useEffect(() => {
    let isMounted = true;
    api.getHealth()
      .then(res => {
        if (isMounted) setHealthData(res);
      })
      .catch(() => {});

    api.getSystemCapabilities()
      .then(caps => {
        if (isMounted && caps) setCapabilitiesData(caps);
      })
      .catch(() => {});

    api.getSandboxStatus()
      .then(diag => {
        if (isMounted && diag) setSandboxDiag(diag);
      })
      .catch(() => {});

    refreshBackupsList();

    if (typeof window !== 'undefined' && window.electronAPI?.getPreferences) {
      window.electronAPI.getPreferences()
        .then(prefs => {
          if (!isMounted || !prefs) return;
          setStrictAstTaint(prefs.strictAstTaint);
          setZeroSecrets(prefs.zeroSecrets);
          setAutoMergeSafe(prefs.autoMergeSafe);
          setNotifyOnCritical(prefs.notifyOnCritical);
          setSandboxTimeout(String(prefs.sandboxTimeout));
        })
        .catch(() => {});
    } else if (typeof window !== 'undefined') {
      try {
        const raw = window.localStorage.getItem(PREFS_STORAGE_KEY);
        if (raw) {
          const parsed = JSON.parse(raw);
          if (typeof parsed.strictAstTaint === 'boolean') setStrictAstTaint(parsed.strictAstTaint);
          if (typeof parsed.zeroSecrets === 'boolean') setZeroSecrets(parsed.zeroSecrets);
          if (typeof parsed.autoMergeSafe === 'boolean') setAutoMergeSafe(parsed.autoMergeSafe);
          if (typeof parsed.notifyOnCritical === 'boolean') setNotifyOnCritical(parsed.notifyOnCritical);
          if (parsed.sandboxTimeout !== undefined) setSandboxTimeout(String(parsed.sandboxTimeout));
        }
      } catch {}
    }

    let unsubscribe: (() => void) | undefined;
    if (typeof window !== 'undefined' && window.electronAPI?.getBackendStatus) {
      window.electronAPI.getBackendStatus().then(st => {
        if (isMounted && st) setDesktopStatus(st);
      }).catch(() => {});
      if (window.electronAPI.onBackendStatus) {
        unsubscribe = window.electronAPI.onBackendStatus((st) => {
          if (isMounted) setDesktopStatus(st);
        });
      }
    }

    let unsubUpdate: (() => void) | undefined;
    if (typeof window !== 'undefined' && window.electronAPI?.getUpdateStatus) {
      window.electronAPI.getUpdateStatus().then(st => {
        if (!isMounted) return;
        if (st) setUpdateStatus(st);
        if ((!st || st.state === 'error' || st.state === 'idle') && (typeof process === 'undefined' || process.env?.NODE_ENV !== 'test')) {
          checkGitHubRelease(false, () => isMounted);
        }
      }).catch(() => {});
      if (window.electronAPI.onUpdateStatus) {
        unsubUpdate = window.electronAPI.onUpdateStatus((st) => {
          if (isMounted) setUpdateStatus(st);
        });
      }
    } else if (typeof process === 'undefined' || process.env?.NODE_ENV !== 'test') {
      checkGitHubRelease(false, () => isMounted);
    }

    return () => {
      isMounted = false;
      if (unsubscribe) unsubscribe();
      if (unsubUpdate) unsubUpdate();
    };
  }, []);

  const checkGitHubRelease = async (showFeedback: boolean, checkMounted: () => boolean = () => true) => {
    try {
      const resp = await fetch(GITHUB_RELEASES_API, {
        headers: { Accept: 'application/vnd.github+json' },
      });
      if (!checkMounted()) return;

      if (resp.status === 404) {
        setWebRelease(null);
        if (showFeedback) setUpdateActionMsg(`You are on the latest version (v${APP_VERSION}).`);
        return;
      }
      if (!resp.ok) {
        throw new Error(`GitHub returned status ${resp.status}`);
      }

      const data = await resp.json();
      if (!checkMounted()) return;

      const latestTag = String(data.tag_name || data.name || '').trim();
      if (latestTag && isNewerVersion(latestTag, updateStatus?.currentVersion || APP_VERSION)) {
        setWebRelease({
          version: latestTag.replace(/^v/i, ''),
          title: data.name || latestTag,
          notes: typeof data.body === 'string' ? data.body.slice(0, 240) : '',
          url: data.html_url || 'https://github.com/Dhineshkumardhina/Red-Mercury/releases',
          publishedAt: data.published_at,
        });
        if (showFeedback) setUpdateActionMsg(`New release ${latestTag} is available.`);
      } else {
        setWebRelease(null);
        if (showFeedback) setUpdateActionMsg(`You are on the latest version (v${APP_VERSION}).`);
      }
    } catch (err: any) {
      if (showFeedback && checkMounted()) {
        setUpdateActionMsg(`Could not check GitHub releases (${err?.message || 'offline'}).`);
      }
    }
  };

  const handleCheckForUpdates = async () => {
    if (isCheckingUpdates) return;
    setIsCheckingUpdates(true);
    setUpdateActionMsg(null);
    try {
      if (window.electronAPI?.checkForUpdates) {
        const res = await window.electronAPI.checkForUpdates();
        setUpdateStatus(res);
        if (res.state === 'available') {
          setWebRelease(null);
          setUpdateActionMsg(`Update v${res.availableUpdate?.version} is ready to download.`);
          return;
        }
        if (res.state === 'not-available') {
          setWebRelease(null);
          setUpdateActionMsg(`You are on the latest version (v${res.currentVersion || APP_VERSION}).`);
          return;
        }
        // If update-manifest.json isn't present on the GitHub release, fall back to GitHub Releases API
        await checkGitHubRelease(true);
      } else {
        await checkGitHubRelease(true);
      }
    } catch (err: any) {
      await checkGitHubRelease(true);
    } finally {
      setIsCheckingUpdates(false);
    }
  };

  const handleDownloadUpdate = async () => {
    if (!window.electronAPI?.downloadUpdate) return;
    try {
      await window.electronAPI.downloadUpdate();
    } catch (err: any) {
      setUpdateActionMsg(`Download failed: ${err.message}`);
    }
  };

  const handleInstallUpdate = async () => {
    if (!window.electronAPI?.installUpdate) return;
    try {
      await window.electronAPI.installUpdate();
    } catch (err: any) {
      setUpdateActionMsg(`Install failed: ${err.message}`);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const timeoutNum = Math.min(600, Math.max(10, Number.parseInt(sandboxTimeout, 10) || 120));
    const prefsPayload = {
      strictAstTaint,
      zeroSecrets,
      autoMergeSafe,
      notifyOnCritical,
      sandboxTimeout: timeoutNum,
    };

    if (typeof window !== 'undefined' && window.electronAPI?.savePreferences) {
      try {
        const saved = await window.electronAPI.savePreferences(prefsPayload);
        setSandboxTimeout(String(saved.sandboxTimeout));
      } catch {}
    } else if (typeof window !== 'undefined') {
      try {
        window.localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(prefsPayload));
      } catch {}
    }

    setSavedToast(true);
    setTimeout(() => setSavedToast(false), 3000);
  };

  const handleRestartEngine = async () => {
    if (!window.electronAPI?.restartBackend || isRestartingEngine) return;
    setIsRestartingEngine(true);
    try {
      const st = await window.electronAPI.restartBackend();
      setDesktopStatus(st);
      const h = await api.getHealth().catch(() => null);
      if (h) setHealthData(h);
      const caps = await api.getSystemCapabilities().catch(() => null);
      if (caps) setCapabilitiesData(caps);
    } finally {
      setIsRestartingEngine(false);
    }
  };

  const handleBuildWorkerImage = async () => {
    if (isBuildingWorkerImage) return;
    setIsBuildingWorkerImage(true);
    setSandboxNotice(null);
    try {
      const res = await api.buildApprovedWorkerImage();
      setSandboxNotice(res.message);
      const diag = await api.getSandboxStatus().catch(() => null);
      if (diag) setSandboxDiag(diag);
    } catch (err: any) {
      setSandboxNotice(err?.message || 'Worker image build failed.');
    } finally {
      setIsBuildingWorkerImage(false);
    }
  };

  const handleCreateBackup = async () => {
    if (isBackupBusy) return;
    setIsBackupBusy(true);
    setBackupNotice(null);
    try {
      const created = await api.createBackup();
      setBackupNotice({
        kind: 'ok',
        text: `Created verified backup ${created.filename} (SHA-256: ${created.sha256.slice(0, 12)}...).`,
      });
      await refreshBackupsList();
    } catch (err: any) {
      setBackupNotice({ kind: 'err', text: err?.message || 'Backup creation failed.' });
    } finally {
      setIsBackupBusy(false);
    }
  };

  const handleVerifyBackup = async (filename: string) => {
    if (isBackupBusy) return;
    setIsBackupBusy(true);
    setBackupNotice(null);
    try {
      const res = await api.verifyBackup(filename);
      setBackupNotice({
        kind: 'ok',
        text: `${res.filename} verified cleanly (DB integrity: ${res.db_integrity}, SHA-256: ${res.sha256.slice(0, 12)}...).`,
      });
    } catch (err: any) {
      setBackupNotice({ kind: 'err', text: err?.message || `Verification failed for ${filename}.` });
    } finally {
      setIsBackupBusy(false);
    }
  };

  const handleRestoreBackup = async (filename: string) => {
    if (isBackupBusy) return;
    setIsBackupBusy(true);
    setBackupNotice(null);
    try {
      const res = await api.restoreBackup(filename, true);
      if (res.requires_restart && window.electronAPI?.restartBackend) {
        const st = await window.electronAPI.restartBackend();
        setDesktopStatus(st);
        setBackupNotice({
          kind: 'ok',
          text: `Restored from ${res.archive_filename} and restarted local security engine. Pre-restore snapshot: ${res.pre_restore_backup || 'none'}.`,
        });
      } else {
        setBackupNotice({
          kind: 'ok',
          text: `Restore staged from ${res.archive_filename}. Restart backend service to apply cleanly.`,
        });
      }
      await refreshBackupsList();
    } catch (err: any) {
      setBackupNotice({ kind: 'err', text: err?.message || `Restore failed for ${filename}.` });
    } finally {
      setIsBackupBusy(false);
    }
  };

  const handleUploadRestore = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || isBackupBusy) return;
    setIsBackupBusy(true);
    setBackupNotice(null);
    try {
      const res = await api.restoreUploadedBackup(file, true);
      if (res.requires_restart && window.electronAPI?.restartBackend) {
        const st = await window.electronAPI.restartBackend();
        setDesktopStatus(st);
        setBackupNotice({
          kind: 'ok',
          text: `Verified and restored ${file.name}; local engine restarted cleanly.`,
        });
      } else {
        setBackupNotice({
          kind: 'ok',
          text: `Verified and staged ${file.name}. Restart backend to apply cleanly.`,
        });
      }
      await refreshBackupsList();
    } catch (err: any) {
      setBackupNotice({ kind: 'err', text: err?.message || 'Uploaded archive failed verification or restore.' });
    } finally {
      setIsBackupBusy(false);
    }
  };

  return (
    <div className="flex flex-col w-full pb-20 font-sans">
      {/* Page Header */}
      <div className="px-6 lg:px-8 py-4 bg-white border-b border-slate-200">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h1 className="text-lg font-semibold text-slate-900 tracking-tight">
              Settings
            </h1>
            <p className="text-xs text-slate-500 mt-0.5">
              Manage your security rules, account, and system preferences.
            </p>
          </div>

          <button
            type="button"
            onClick={handleSave}
            className="px-4 py-1.5 bg-slate-900 hover:bg-slate-800 text-white rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer self-start sm:self-auto"
          >
            <span className="material-symbols-outlined text-sm">save</span>
            <span>Save Settings</span>
          </button>
        </div>
      </div>

      <div className="px-6 lg:px-8 py-6 max-w-4xl space-y-5">
        {/* Saved Success Alert */}
        {savedToast && (
          <div className="p-3 rounded-xl bg-slate-900 text-white text-xs flex items-center gap-2 animate-in fade-in">
            <span className="material-symbols-outlined text-sm">check_circle</span>
            <span className="font-medium">Settings saved.</span>
          </div>
        )}

        {/* 1. Account Profile */}
        <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <h2 className="text-sm font-semibold text-slate-900">Account</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Your signed-in profile and role.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div>
              <span className="text-[11px] text-slate-400 block mb-1">Name</span>
              <span className="font-semibold text-slate-900 text-sm">{user?.fullName || 'User'}</span>
            </div>

            <div>
              <span className="text-[11px] text-slate-400 block mb-1">Email</span>
              <span className="text-slate-700">{user?.email || 'Not signed in'}</span>
            </div>

            <div>
              <span className="text-[11px] text-slate-400 block mb-1">Role</span>
              <span className="inline-flex items-center px-2.5 py-0.5 rounded-md bg-slate-100 text-slate-800 font-medium border border-slate-200 text-xs capitalize">
                {user?.role || 'analyst'}
              </span>
            </div>
          </div>
        </div>

        {/* 2. Security Rules */}
        <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <h2 className="text-sm font-semibold text-slate-900">Security Gate Settings</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Choose which safety checks run automatically on your code.
            </p>
          </div>

          <div className="space-y-2.5">
            <label className="flex items-center justify-between p-3.5 rounded-xl border border-slate-200 bg-slate-50/40 hover:bg-slate-50 cursor-pointer transition-colors">
              <div className="pr-4">
                <span className="font-semibold text-xs text-slate-900 block">
                  Strict AST Taint Verification
                </span>
                <span className="text-[11px] text-slate-500">
                  Require all dataflow issues to be fully cleared before approving a fix.
                </span>
              </div>
              <input
                type="checkbox"
                checked={strictAstTaint}
                onChange={e => setStrictAstTaint(e.target.checked)}
                className="w-4 h-4 accent-slate-900 rounded border-slate-300 cursor-pointer"
              />
            </label>

            <label className="flex items-center justify-between p-3.5 rounded-xl border border-slate-200 bg-slate-50/40 hover:bg-slate-50 cursor-pointer transition-colors">
              <div className="pr-4">
                <span className="font-semibold text-xs text-slate-900 block">
                  Zero Hardcoded Secrets Policy
                </span>
                <span className="text-[11px] text-slate-500">
                  Block passwords, API keys, and private tokens from entering your code.
                </span>
              </div>
              <input
                type="checkbox"
                checked={zeroSecrets}
                onChange={e => setZeroSecrets(e.target.checked)}
                className="w-4 h-4 accent-slate-900 rounded border-slate-300 cursor-pointer"
              />
            </label>

            <label className="flex items-center justify-between p-3.5 rounded-xl border border-slate-200 bg-slate-50/40 hover:bg-slate-50 cursor-pointer transition-colors">
              <div className="pr-4">
                <span className="font-semibold text-xs text-slate-900 block">
                  Auto-Merge Verified Fixes
                </span>
                <span className="text-[11px] text-slate-500">
                  Automatically approve fixes when all security checks and tests pass.
                </span>
              </div>
              <input
                type="checkbox"
                checked={autoMergeSafe}
                onChange={e => setAutoMergeSafe(e.target.checked)}
                className="w-4 h-4 accent-slate-900 rounded border-slate-300 cursor-pointer"
              />
            </label>

            <label className="flex items-center justify-between p-3.5 rounded-xl border border-slate-200 bg-slate-50/40 hover:bg-slate-50 cursor-pointer transition-colors">
              <div className="pr-4">
                <span className="font-semibold text-xs text-slate-900 block">
                  Instant Alerts for Critical Findings
                </span>
                <span className="text-[11px] text-slate-500">
                  Notify immediately when high-risk vulnerabilities or leaked secrets are found.
                </span>
              </div>
              <input
                type="checkbox"
                checked={notifyOnCritical}
                onChange={e => setNotifyOnCritical(e.target.checked)}
                className="w-4 h-4 accent-slate-900 rounded border-slate-300 cursor-pointer"
              />
            </label>
          </div>

          <div className="pt-1">
            <label className="block text-xs font-medium text-slate-700 mb-1">
              Sandbox Timeout (Seconds)
            </label>
            <input
              type="number"
              value={sandboxTimeout}
              onChange={e => setSandboxTimeout(e.target.value)}
              className="w-32 px-3 py-1.5 bg-white border border-slate-200 rounded-lg text-xs text-slate-900 focus:border-slate-400 focus:outline-hidden"
            />
          </div>
        </div>

        {/* 3. About & Updates */}
        <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-100 pb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">About &amp; Updates</h2>
              <p className="text-xs text-slate-500 mt-0.5">App version, system status, and developer releases.</p>
            </div>
            <span className="px-2.5 py-0.5 text-[11px] font-medium rounded-md bg-slate-100 text-slate-700 border border-slate-200">
              {typeof navigator !== 'undefined' && !navigator.onLine
                ? 'Offline'
                : (capabilitiesData?.offline_mode ?? healthData?.offline_mode ?? true)
                ? 'Local Engine'
                : 'Connected'}
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
              <span className="text-[11px] text-slate-400 block mb-1">Status</span>
              <span className="font-semibold text-slate-900">
                {healthData?.status ? healthData.status.toUpperCase() : 'OK'}
              </span>
            </div>

            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
              <span className="text-[11px] text-slate-400 block mb-1">App Version</span>
              <span className="font-semibold text-slate-900">v{updateStatus?.currentVersion || APP_VERSION}</span>
            </div>

            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
              <span className="text-[11px] text-slate-400 block mb-1">Updates</span>
              <span className="font-semibold text-slate-900">
                {updateStatus?.state === 'available'
                  ? `v${updateStatus.availableUpdate?.version} Ready`
                  : updateStatus?.state === 'ready-to-install'
                  ? 'Ready to Install'
                  : webRelease
                  ? `v${webRelease.version} Available`
                  : 'Up to Date'}
              </span>
            </div>

            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
              <span className="text-[11px] text-slate-400 block mb-1">Docker Sandbox</span>
              <span className="font-semibold text-slate-900">
                {sandboxDiag?.ready ? 'Ready' : 'Unavailable'}
              </span>
            </div>
          </div>

          {webRelease && (
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
              <div>
                <div className="font-semibold text-slate-900">
                  Update Available: {webRelease.title}
                </div>
                {webRelease.notes && (
                  <p className="text-[11px] text-slate-600 mt-0.5 line-clamp-2">{webRelease.notes}</p>
                )}
              </div>
              <a
                href={webRelease.url}
                target="_blank"
                rel="noopener noreferrer"
                className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-medium text-xs shrink-0 text-center"
              >
                View Release
              </a>
            </div>
          )}

          {updateActionMsg && (
            <p className="text-xs text-slate-600 bg-slate-50 p-2.5 rounded-lg border border-slate-200">
              {updateActionMsg}
            </p>
          )}

          {sandboxNotice && (
            <p className="text-xs text-slate-600 bg-slate-50 p-2.5 rounded-lg border border-slate-200">
              {sandboxNotice}
            </p>
          )}

          <div className="pt-1 flex flex-wrap items-center justify-end gap-2 text-xs">
            {sandboxDiag?.daemon?.available && !sandboxDiag?.worker_image?.available && (
              <button
                type="button"
                disabled={isBuildingWorkerImage}
                onClick={handleBuildWorkerImage}
                className="px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-medium cursor-pointer disabled:opacity-50"
              >
                {isBuildingWorkerImage ? 'Building Sandbox...' : 'Build Sandbox Image'}
              </button>
            )}
            {desktopStatus && window.electronAPI?.restartBackend && (
              <button
                type="button"
                onClick={handleRestartEngine}
                disabled={isRestartingEngine}
                className="px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-medium cursor-pointer disabled:opacity-50"
              >
                {isRestartingEngine ? 'Restarting...' : 'Restart Engine'}
              </button>
            )}
            {updateStatus?.state === 'available' && (
              <button
                type="button"
                onClick={handleDownloadUpdate}
                className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-medium cursor-pointer"
              >
                Download Update
              </button>
            )}
            {updateStatus?.state === 'ready-to-install' && (
              <button
                type="button"
                onClick={handleInstallUpdate}
                className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-medium cursor-pointer"
              >
                Restart &amp; Install
              </button>
            )}
            <button
              type="button"
              onClick={handleCheckForUpdates}
              disabled={isCheckingUpdates || updateStatus?.state === 'downloading'}
              className="px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-medium cursor-pointer disabled:opacity-50"
            >
              {isCheckingUpdates ? 'Checking...' : 'Check for Updates'}
            </button>
          </div>
        </div>

        {/* 4. Backup & Restore */}
        <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Backup &amp; Restore</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Save or restore your local projects and settings.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <input
                ref={restoreFileInputRef}
                type="file"
                accept=".rmbkp"
                onChange={handleUploadRestore}
                className="hidden"
              />
              <button
                type="button"
                disabled={!backupsSupported || isBackupBusy}
                onClick={() => restoreFileInputRef.current?.click()}
                className="px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 text-xs font-medium cursor-pointer disabled:opacity-50"
              >
                Restore Backup
              </button>
              <button
                type="button"
                disabled={!backupsSupported || isBackupBusy}
                onClick={handleCreateBackup}
                className="px-3.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium cursor-pointer disabled:opacity-50"
              >
                {isBackupBusy ? 'Working...' : 'Create Backup'}
              </button>
            </div>
          </div>

          {backupNotice && (
            <div className="p-3 rounded-lg border border-slate-200 bg-slate-50 text-slate-800 text-xs">
              {backupNotice.text}
            </div>
          )}

          {backups.length === 0 ? (
            <p className="text-xs text-slate-500 py-1">
              No backups saved yet.
            </p>
          ) : (
            <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
              {backups.map((b) => (
                <div
                  key={b.filename}
                  className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs bg-white"
                >
                  <div>
                    <div className="font-mono font-medium text-slate-900">{b.filename}</div>
                    <div className="text-[11px] text-slate-500">
                      {Math.max(1, Math.round(b.size_bytes / 1024))} KB
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={isBackupBusy}
                      onClick={() => handleVerifyBackup(b.filename)}
                      className="px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-medium cursor-pointer"
                    >
                      Verify
                    </button>
                    <a
                      href={api.getBackupDownloadUrl(b.filename)}
                      download={b.filename}
                      className="px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-medium"
                    >
                      Download
                    </a>
                    <button
                      type="button"
                      disabled={isBackupBusy}
                      onClick={() => handleRestoreBackup(b.filename)}
                      className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 text-white font-medium cursor-pointer"
                    >
                      Restore
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
