import type { DetectionSignal, ModuleId, ModuleLifecycleState } from '@/shared/types';

export interface ModuleExecutionResult<TMetadata> {
  moduleId: ModuleId;
  displayName: string;
  lifecycle: ModuleLifecycleState;
  durationMs: number;
  summary: string;
  metadata: TMetadata;
  signals: DetectionSignal[];
}

export interface DetectionModule<TInput, TMetadata> {
  readonly id: ModuleId;
  readonly displayName: string;
  readonly lifecycle: ModuleLifecycleState;
  analyze(input: TInput): Promise<ModuleExecutionResult<TMetadata>>;
}
