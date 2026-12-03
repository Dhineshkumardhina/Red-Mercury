import React, { useState, useMemo } from 'react';
import { Play, Download } from 'lucide-react';
import { VerificationItem } from '../../types';
import { ApiRepository, ApiFinding } from '../../services/api';
import { PrioritizedRemediationQueueCard } from './PrioritizedRemediationQueueCard';

interface DashboardScreenProps {
  verificationItems: VerificationItem[];
  liveRepos?: ApiRepository[];
  liveFindings?: ApiFinding[];
  isLoadingLive?: boolean;
  onOpenDiffModal: (item: VerificationItem) => void;
  onOpenCrashModal: (item: VerificationItem) => void;
  onOpenScanModal: (target?: string) => void;
  onOpenExportModal: () => void;
  onNavigateToQueue: () => void;
  onNavigateToFindings: (filter?: string) => void;
  onNavigateToRepositories: () => void;
  onApproveAndMerge?: (id: string, prNumber?: number) => void;
  mergedPrs?: Set<number>;
  onShowToast?: (message: string) => void;
}

export const DashboardScreen: React.FC<DashboardScreenProps> = ({
  verificationItems,
  liveRepos = [],
  liveFindings = [],
  onOpenDiffModal,
  onOpenScanModal,
  onOpenExportModal,
  onNavigateToQueue,
  onNavigateToFindings,
  onNavigateToRepositories,
}) => {
  const [selectedRepoFilter, setSelectedRepoFilter] = useState<string>('all');

  const activeRepo = useMemo(() => {
    if (selectedRepoFilter === 'all') return null;
    return liveRepos.find(r => r.name === selectedRepoFilter) || null;
  }, [liveRepos, selectedRepoFilter]);

  const findingsStats = useMemo(() => {
    const list = activeRepo
      ? liveFindings.filter(f => f.repo_id === activeRepo.id)
      : liveFindings;

    if (list.length > 0) {
      return {
        total: list.length,
        critical: list.filter(f => f.severity === 'CRITICAL').length,
        high: list.filter(f => f.severity === 'HIGH').length,
        medium: list.filter(f => f.severity === 'MEDIUM').length,
        low: list.filter(f => f.severity === 'LOW').length,
      };
    }

    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    const items = activeRepo
      ? verificationItems.filter(i => i.repo.toLowerCase().includes(activeRepo.name.toLowerCase()))
      : verificationItems;

    items.forEach(item => {
      critical += item.findingsCount.critical || 0;
      high += item.findingsCount.high || 0;
      medium += item.findingsCount.med || 0;
      low += item.findingsCount.low || 0;
    });
    return { total: critical + high + medium + low, critical, high, medium, low };
  }, [liveFindings, verificationItems, activeRepo]);

  const verificationStats = useMemo(() => {
    const items = activeRepo
      ? verificationItems.filter(i => i.repo.toLowerCase().includes(activeRepo.name.toLowerCase()))
      : verificationItems;
    const verified = items.filter(i => i.status === 'verified').length;
    const failed = items.filter(i => i.status === 'failed').length;
    const inconclusive = items.filter(i => i.status === 'inconclusive').length;
    const total = verified + failed + inconclusive;
    return { verified, total };
  }, [verificationItems, activeRepo]);

  return (
    <div className="flex flex-col w-full pb-12 font-sans">
      {/* Clean Header */}
      <div className="px-6 lg:px-8 py-4 bg-white border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 tracking-tight">
            Security Overview
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Track your connected projects, security issues, and verified fixes.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {liveRepos.length > 0 && (
            <select
              aria-label="Filter by repository"
              value={selectedRepoFilter}
              onChange={e => setSelectedRepoFilter(e.target.value)}
              className="px-2.5 py-1.5 bg-white rounded-lg border border-slate-200 text-slate-700 text-xs font-medium focus:outline-hidden focus:border-slate-400 cursor-pointer"
            >
              <option value="all">All Projects ({liveRepos.length})</option>
              {liveRepos.map(r => (
                <option key={r.id} value={r.name}>
                  {r.name}
                </option>
              ))}
            </select>
          )}

          <button
            type="button"
            onClick={onOpenExportModal}
            className="px-3 py-1.5 rounded-lg bg-white hover:bg-slate-50 text-slate-700 font-medium text-xs border border-slate-200 transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5 text-slate-500" />
            <span>Export</span>
          </button>

          <button
            type="button"
            onClick={() => onOpenScanModal(selectedRepoFilter !== 'all' ? selectedRepoFilter : undefined)}
            className="px-3.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-medium text-xs transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>Run Scan</span>
          </button>
        </div>
      </div>

      <div className="px-6 lg:px-8 py-6 space-y-6">
        {/* 3 Essential Monochromatic Summary Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <button
            type="button"
            onClick={onNavigateToRepositories}
            className="bg-white rounded-xl p-4 border border-slate-200 hover:border-slate-300 transition-colors text-left cursor-pointer"
          >
            <div className="text-xs font-medium text-slate-500">Projects</div>
            <div className="text-2xl font-bold text-slate-900 mt-1 tabular-nums">
              {liveRepos.length}
            </div>
            <div className="text-xs text-slate-400 mt-1">
              Connected codebases
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigateToFindings()}
            className="bg-white rounded-xl p-4 border border-slate-200 hover:border-slate-300 transition-colors text-left cursor-pointer"
          >
            <div className="text-xs font-medium text-slate-500">Issues Found</div>
            <div className="text-2xl font-bold text-slate-900 mt-1 tabular-nums">
              {findingsStats.total}
            </div>
            <div className="text-xs text-slate-400 mt-1">
              {findingsStats.critical + findingsStats.high} high priority · {findingsStats.medium + findingsStats.low} other
            </div>
          </button>

          <button
            type="button"
            onClick={onNavigateToQueue}
            className="bg-white rounded-xl p-4 border border-slate-200 hover:border-slate-300 transition-colors text-left cursor-pointer"
          >
            <div className="text-xs font-medium text-slate-500">Fixes Verified</div>
            <div className="text-2xl font-bold text-slate-900 mt-1 tabular-nums">
              {verificationStats.verified}
            </div>
            <div className="text-xs text-slate-400 mt-1">
              {verificationStats.total > 0 ? `${verificationStats.verified} of ${verificationStats.total} passed` : 'Ready for verification'}
            </div>
          </button>
        </div>

        {/* Essential Issues List */}
        <PrioritizedRemediationQueueCard
          onOpenDiffModal={onOpenDiffModal}
          onNavigateToFinding={() => onNavigateToFindings()}
          repoFilter={selectedRepoFilter !== 'all' ? selectedRepoFilter : undefined}
        />
      </div>
    </div>
  );
};
