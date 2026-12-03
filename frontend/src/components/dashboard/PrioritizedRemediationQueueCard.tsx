import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { api, RemediationQueueItem } from '../../services/api';
import { VerificationItem } from '../../types';

interface PrioritizedRemediationQueueCardProps {
  onOpenDiffModal?: (item: VerificationItem) => void;
  onNavigateToFinding?: (findingId: string) => void;
  repoFilter?: string;
}

const PRIORITY_STYLES: Record<string, string> = {
  CRITICAL: 'bg-slate-900 text-white border-slate-900',
  HIGH: 'bg-slate-200 text-slate-900 border-slate-300',
  MEDIUM: 'bg-slate-100 text-slate-700 border-slate-200',
  LOW: 'bg-white text-slate-600 border-slate-200',
};

const STATUS_LABELS: Record<string, string> = {
  VERIFIED_FIX_READY: 'Fixed',
  PATCH_PENDING_REVIEW: 'Pending review',
  PATCH_FAILED_TESTS: 'Check failed',
  ANALYSIS_AVAILABLE: 'Needs fix',
};

export const PrioritizedRemediationQueueCard: React.FC<PrioritizedRemediationQueueCardProps> = ({
  onOpenDiffModal,
  onNavigateToFinding,
  repoFilter,
}) => {
  const navigate = useNavigate();
  const [allItems, setAllItems] = useState<RemediationQueueItem[]>([]);
  const [selectedPriority, setSelectedPriority] = useState<string>('all');
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    let active = true;
    setIsLoading(true);
    api.getRemediationQueue()
      .then(items => {
        if (active) setAllItems(Array.isArray(items) ? items : []);
      })
      .catch(() => {
        if (active) setAllItems([]);
      })
      .finally(() => {
        if (active) setIsLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const repoScopedItems = useMemo(() => {
    if (!repoFilter || repoFilter === 'all') return allItems;
    const target = repoFilter.toLowerCase();
    return allItems.filter(item => item.repo_name?.toLowerCase().includes(target));
  }, [allItems, repoFilter]);

  const filteredItems = useMemo(() => {
    if (selectedPriority === 'all') return repoScopedItems;
    return repoScopedItems.filter(
      item => item.contextual_priority?.toLowerCase() === selectedPriority
    );
  }, [repoScopedItems, selectedPriority]);

  const handleRowClick = (findingId: string) => {
    if (onNavigateToFinding) {
      onNavigateToFinding(findingId);
    } else {
      navigate(`/findings/${findingId}`);
    }
  };

  return (
    <div className="rounded-xl bg-white border border-slate-200 overflow-hidden">
      <div className="px-4 py-3 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center gap-3 flex-wrap">
          <h2 className="text-sm font-semibold text-slate-900">Issues to Fix</h2>
          <div className="flex items-center gap-1">
            {(['all', 'critical', 'high', 'medium', 'low'] as const).map(level => (
              <button
                key={level}
                type="button"
                onClick={() => setSelectedPriority(level)}
                className={`px-2 py-0.5 text-xs rounded-md capitalize cursor-pointer transition-colors ${
                  selectedPriority === level
                    ? 'bg-slate-900 text-white font-medium'
                    : 'text-slate-600 hover:bg-slate-100'
                }`}
              >
                {level}
              </button>
            ))}
          </div>
        </div>

        <button
          type="button"
          onClick={() => navigate('/findings')}
          className="text-xs text-slate-600 hover:text-slate-900 font-medium cursor-pointer self-start sm:self-auto"
        >
          View all
        </button>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="bg-slate-50 border-b border-slate-200 text-slate-500">
              <th className="py-2 px-4 font-medium w-24">Priority</th>
              <th className="py-2 px-4 font-medium">Issue</th>
              <th className="py-2 px-4 font-medium w-32">Status</th>
              <th className="py-2 px-4 font-medium w-24 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {isLoading ? (
              <tr>
                <td colSpan={4} className="py-6 text-center text-slate-400">
                  Loading...
                </td>
              </tr>
            ) : filteredItems.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-6 text-center text-slate-500">
                  No open issues found. Your projects are clean.
                </td>
              </tr>
            ) : (
              filteredItems.map(item => {
                const priority = (item.contextual_priority || 'LOW').toUpperCase();
                return (
                  <tr
                    key={item.finding_id}
                    onClick={() => handleRowClick(item.finding_id)}
                    className="hover:bg-slate-50/70 cursor-pointer"
                  >
                    <td className="py-2.5 px-4">
                      <span
                        className={`inline-block px-2 py-0.5 rounded-md text-[11px] font-semibold border capitalize ${
                          PRIORITY_STYLES[priority] || PRIORITY_STYLES.LOW
                        }`}
                      >
                        {priority.toLowerCase()}
                      </span>
                    </td>
                    <td className="py-2.5 px-4">
                      <div className="font-medium text-slate-900 truncate max-w-xl">
                        {item.title}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5 truncate max-w-xl">
                        {item.repo_name} · {item.file_path}:{item.line_number}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 text-slate-600">
                      {STATUS_LABELS[item.remediation_status] || 'Needs fix'}
                    </td>
                    <td className="py-2.5 px-4 text-right" onClick={e => e.stopPropagation()}>
                      {item.linkage?.patch_proposal_id && onOpenDiffModal ? (
                        <button
                          type="button"
                          onClick={() =>
                            onOpenDiffModal({
                              id: item.finding_id,
                              repo: item.repo_name,
                              branch: 'main',
                              gitHash: 'HEAD',
                              engine: item.scanner_name,
                              target: item.file_path,
                              findingsCount: { critical: 1 },
                              status: 'verified',
                              message: item.title,
                              executionTime: '1.2s',
                              timestamp: 'Just now',
                            })
                          }
                          className="px-2.5 py-1 bg-slate-900 hover:bg-slate-800 text-white rounded-md text-xs font-medium cursor-pointer"
                        >
                          Review
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => handleRowClick(item.finding_id)}
                          className="px-2.5 py-1 bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 rounded-md text-xs font-medium cursor-pointer"
                        >
                          Open
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
