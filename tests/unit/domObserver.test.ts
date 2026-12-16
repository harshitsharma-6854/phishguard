import { describe, expect, it } from 'vitest';
import { extractPageSignals } from '@/content/domObserver';

describe('extractPageSignals', () => {
  it('collects structural counts without reading input values or passwords', () => {
    document.body.innerHTML = `
      <form action="https://external.example/submit">
        <input type="text" name="username" value="sensitive-user" />
        <input type="password" name="pwd" value="super-secret-password" />
      </form>
      <form action="/local-submit"></form>
      <iframe src="https://ads.example/frame" width="0" height="0"></iframe>
      <iframe src="/widget"></iframe>
      <a href="/about">Internal</a>
      <a href="https://partner.example/docs">External</a>
    `;

    const signals = extractPageSignals(document, 'https://app.example/login');

    expect(signals.origin).toBe('https://app.example');
    expect(signals.protocol).toBe('https');
    expect(signals.formCount).toBe(2);
    expect(signals.hasPasswordInput).toBe(true);
    expect(signals.externalFormActionCount).toBe(1);
    expect(signals.iframeCount).toBe(2);
    expect(signals.hiddenIframeCount).toBe(1);
    expect(signals.totalLinkCount).toBe(2);
    expect(signals.externalLinkCount).toBe(1);
    expect(JSON.stringify(signals)).not.toContain('super-secret-password');
    expect(JSON.stringify(signals)).not.toContain('sensitive-user');
  });
});
