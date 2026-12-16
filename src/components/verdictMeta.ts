import type {
  ImplementationStage,
  ModuleLifecycleState,
  RiskVerdict,
  SignalSeverity,
} from '@/shared/types';
import type { BadgeTone } from './Badge';

export function getVerdictMeta(verdict: RiskVerdict): {
  label: string;
  shortLabel: string;
  tone: BadgeTone;
  strokeColor: string;
  textColor: string;
  description: string;
} {
  switch (verdict) {
    case 'not_evaluated':
      return {
        label: 'Not Evaluated',
        shortLabel: 'Not Evaluated',
        tone: 'neutral',
        strokeColor: '#75777D',
        textColor: 'text-on-surface-variant',
        description: 'No risk rules active for this scan; structural telemetry recorded.',
      };
    case 'low':
      return {
        label: 'Safe',
        shortLabel: 'Safe',
        tone: 'success',
        strokeColor: '#26C289',
        textColor: 'text-primary',
        description: 'Evaluated signals indicate low risk.',
      };
    case 'moderate':
      return {
        label: 'Suspicious',
        shortLabel: 'Suspicious',
        tone: 'warning',
        strokeColor: '#EE9800',
        textColor: 'text-warning',
        description: 'Moderate risk indicators observed; review details before proceeding.',
      };
    case 'elevated':
      return {
        label: 'Suspicious (Elevated)',
        shortLabel: 'Elevated',
        tone: 'warning',
        strokeColor: '#EE9800',
        textColor: 'text-warning',
        description: 'Multiple risk factors detected; exercise caution.',
      };
    case 'high':
      return {
        label: 'Malicious / High Risk',
        shortLabel: 'High Risk',
        tone: 'danger',
        strokeColor: '#FF5451',
        textColor: 'text-error',
        description: 'Critical risk match detected.',
      };
  }
}

export function getLifecycleBadge(lifecycle: ModuleLifecycleState): {
  label: string;
  tone: BadgeTone;
} {
  switch (lifecycle) {
    case 'ready':
      return { label: 'Operational', tone: 'success' };
    case 'foundation_stub':
      return { label: 'Structural Only', tone: 'info' };
    case 'unconfigured':
      return { label: 'Unconfigured', tone: 'neutral' };
    case 'disabled':
      return { label: 'Disabled', tone: 'warning' };
    case 'error':
      return { label: 'Error', tone: 'danger' };
  }
}

export function getImplementationStageMeta(stage?: ImplementationStage): {
  label: string;
  tone: BadgeTone;
} {
  switch (stage) {
    case 'implemented':
      return { label: 'Implemented', tone: 'success' };
    case 'partial':
      return { label: 'Partially Implemented', tone: 'warning' };
    case 'not_implemented':
    default:
      return { label: 'Not Yet Implemented', tone: 'neutral' };
  }
}

export function getSeverityBadge(severity: SignalSeverity): {
  label: string;
  tone: BadgeTone;
} {
  switch (severity) {
    case 'high':
      return { label: 'High', tone: 'danger' };
    case 'medium':
      return { label: 'Medium', tone: 'warning' };
    case 'low':
      return { label: 'Low', tone: 'info' };
    case 'info':
    default:
      return { label: 'Info', tone: 'neutral' };
  }
}

export function formatTimestamp(epochMs: number): string {
  return new Date(epochMs).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}
