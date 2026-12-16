export type NavigationPhase =
  | 'before_navigate'
  | 'committed'
  | 'completed'
  | 'history_state_updated'
  | 'error';

export interface NavigationEventRecord {
  tabId: number;
  url: string;
  phase: NavigationPhase;
  timestamp: number;
  frameId: number;
  transitionType?: string;
  transitionQualifiers?: string[];
}

export type NavigationEventHandler = (
  event: NavigationEventRecord,
) => void | Promise<void>;
