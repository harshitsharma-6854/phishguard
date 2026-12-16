import { describe, expect, it } from 'vitest';
import {
  getTransportProtocol,
  isInspectableUrl,
  normalizeDomainInput,
  sanitizeUrlForPrivacy,
} from '@/shared/urlUtils';

describe('urlUtils', () => {
  it('accepts only http and https URLs as inspectable', () => {
    expect(isInspectableUrl('https://example.com/login')).toBe(true);
    expect(isInspectableUrl('http://localhost:3000/test')).toBe(true);
    expect(isInspectableUrl('chrome://extensions')).toBe(false);
    expect(isInspectableUrl('chrome-extension://abcdef/popup.html')).toBe(false);
    expect(isInspectableUrl('about:blank')).toBe(false);
    expect(isInspectableUrl('file:///etc/passwd')).toBe(false);
    expect(isInspectableUrl('not-a-url')).toBe(false);
  });

  it('strips credentials, fragments, and query parameters when configured', () => {
    const raw = 'https://user:secret@example.com/auth?token=abc123#section';
    expect(sanitizeUrlForPrivacy(raw, true)).toBe('https://example.com/auth');
    expect(sanitizeUrlForPrivacy(raw, false)).toBe(
      'https://example.com/auth?token=abc123',
    );
  });

  it('maps transport protocol without claiming certificate inspection', () => {
    expect(getTransportProtocol(new URL('https://example.com'))).toBe('https');
    expect(getTransportProtocol(new URL('http://example.com'))).toBe('http');
    expect(getTransportProtocol(new URL('ftp://example.com'))).toBe('other');
  });

  it('normalizes domain inputs and rejects invalid entries', () => {
    expect(normalizeDomainInput('https://Sub.Example.COM/path?a=1')).toBe(
      'sub.example.com',
    );
    expect(normalizeDomainInput('Example.Org:8443/login')).toBe('example.org');
    expect(normalizeDomainInput('invalid')).toBeNull();
    expect(normalizeDomainInput('   ')).toBeNull();
  });
});
