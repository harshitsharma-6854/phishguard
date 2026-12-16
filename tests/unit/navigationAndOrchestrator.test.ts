import { describe, expect, it, vi } from 'vitest';
import { createMessageHandler } from '@/background/messageRouter';
import { ScanOrchestrator } from '@/background/scanOrchestrator';
import { NavigationMonitor } from '@/navigation/navigationMonitor';
import { PhishGuardRepository } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';

describe('NavigationMonitor and ScanOrchestrator integration', () => {
  it('filters subframes, non-web schemes, and duplicate events', async () => {
    const handler = vi.fn();
    const monitor = new NavigationMonitor(handler);

    expect(
      await monitor.processEvent({
        tabId: 1,
        url: 'chrome://settings',
        phase: 'completed',
        timestamp: 100,
        frameId: 0,
      }),
    ).toBe(false);

    expect(
      await monitor.processEvent({
        tabId: 1,
        url: 'https://example.com',
        phase: 'completed',
        timestamp: 101,
        frameId: 2,
      }),
    ).toBe(false);

    expect(
      await monitor.processEvent({
        tabId: 1,
        url: 'https://example.com',
        phase: 'completed',
        timestamp: 102,
        frameId: 0,
      }),
    ).toBe(true);

    expect(
      await monitor.processEvent({
        tabId: 1,
        url: 'https://example.com',
        phase: 'completed',
        timestamp: 103,
        frameId: 0,
      }),
    ).toBe(false);

    expect(handler).toHaveBeenCalledTimes(1);
  });

  it('executes full background message routing and Phase 1 scan pipeline', async () => {
    const repository = new PhishGuardRepository(new MemoryStorageAdapter());
    await repository.initialize();
    const orchestrator = new ScanOrchestrator(repository);

    const handleMessage = createMessageHandler({
      repository,
      orchestrator,
      resolveActiveTab: async () => ({
        id: 7,
        url: 'https://example.com/signin?session=secret',
      }),
    });

    const ping = await handleMessage({ type: 'PING' }, {});
    expect(ping).toMatchObject({ ok: true });

    const scanRes = (await handleMessage(
      { type: 'SCAN_ACTIVE_TAB' },
      {},
    )) as { ok: boolean; assessment?: { url: string; score: number | null; verdict: string } };

    expect(scanRes.ok).toBe(true);
    expect(scanRes.assessment?.url).toBe('https://example.com/signin');
    expect(scanRes.assessment?.score).toBe(0);
    expect(scanRes.assessment?.verdict).toBe('low');

    const dashboard = (await handleMessage(
      { type: 'GET_DASHBOARD_STATE' },
      {},
    )) as { ok: boolean; history: unknown[]; modules: unknown[]; threatProviders: unknown[] };

    expect(dashboard.ok).toBe(true);
    expect(dashboard.history).toHaveLength(1);
    expect(dashboard.modules).toHaveLength(6);
    expect(dashboard.threatProviders).toHaveLength(3);
  });
});
