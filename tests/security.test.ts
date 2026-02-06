import { describe, it, expect } from 'vitest';
import {
  validateURL,
  validateGeographyUrl,
  sanitizeString,
  sanitizeSVG,
  validateEventHandler,
} from '../src/utils';

describe('Security Utilities', () => {
  describe('validateURL', () => {
    it('should allow valid HTTPS URLs', () => {
      expect(validateURL('https://example.com/data.json')).toContain('https://example.com/data.json');
    });

    it('should block dangerous protocols', () => {
      expect(() => validateURL('javascript:alert(1)')).toThrow();
      expect(() => validateURL('data:text/html,<script>alert(1)</script>')).toThrow();
      expect(() => validateURL('file:///etc/passwd')).toThrow();
    });

    it('should block hostnames with dangerous characters', () => {
      expect(() => validateURL('https://example.com..evil.com/')).toThrow();
      expect(() => validateURL('https://example.com%2fevil.com/')).toThrow();
    });
  });

  describe('isPrivateIPAddress (via validateGeographyUrl)', () => {
    it('should block private IPv4 ranges', () => {
      expect(() => validateGeographyUrl('https://10.0.0.1/map.json')).toThrow(/private IP address/);
      expect(() => validateGeographyUrl('https://172.16.0.1/map.json')).toThrow(/private IP address/);
      expect(() => validateGeographyUrl('https://192.168.1.1/map.json')).toThrow(/private IP address/);
      expect(() => validateGeographyUrl('https://169.254.169.254/map.json')).toThrow(/private IP address/);
    });

    it('should block 0.0.0.0', () => {
      expect(() => validateGeographyUrl('https://0.0.0.0/map.json')).toThrow(/private IP address/);
    });

    it('should block loopback range 127.0.0.0/8', () => {
      expect(() => validateGeographyUrl('https://127.0.0.1/map.json')).toThrow();
      expect(() => validateGeographyUrl('https://127.1.2.3/map.json')).toThrow();
    });

    it('should block private IPv6 ranges', () => {
      expect(() => validateGeographyUrl('https://[::1]/map.json')).toThrow();
      expect(() => validateGeographyUrl('https://[fe80::1]/map.json')).toThrow(/private IP address/);
      expect(() => validateGeographyUrl('https://[fc00::]/map.json')).toThrow(/private IP address/);
      expect(() => validateGeographyUrl('https://[::ffff:192.168.1.1]/map.json')).toThrow(/private IP address/);
    });

    it('should allow public IPs', () => {
      // 8.8.8.8 is a public Google DNS IP
      expect(() => validateGeographyUrl('https://8.8.8.8/map.json')).not.toThrow(/private IP address/);
    });

    it('should NOT block domains starting with 127 (no false positives)', () => {
      expect(() => validateGeographyUrl('https://127.example.com/map.json')).not.toThrow();
    });
  });

  describe('sanitizeSVG', () => {
    it('should remove script tags', () => {
      const input = '<svg><script>alert(1)</script><path d="M0,0 L10,10" /></svg>';
      const sanitized = sanitizeSVG(input);
      expect(sanitized).not.toContain('<script>');
      expect(sanitized).toContain('<path');
    });

    it('should remove animate and set tags', () => {
      const input = '<svg><animate onbegin="alert(1)" /><set attributeName="onmouseover" to="alert(1)" /></svg>';
      const sanitized = sanitizeSVG(input);
      expect(sanitized).not.toContain('<animate');
      expect(sanitized).not.toContain('<set');
    });

    it('should remove event handlers', () => {
      const input = '<path onclick="alert(1)" d="M0,0" />';
      const sanitized = sanitizeSVG(input);
      expect(sanitized).not.toContain('onclick');
    });
  });

  describe('validateEventHandler', () => {
    it('should allow safe functions', () => {
      const safe = (e: any) => console.log(e);
      expect(validateEventHandler(safe)).toBe(safe);
    });

    it('should block functions with eval', () => {
      const dangerous = () => eval('alert(1)');
      expect(() => validateEventHandler(dangerous)).toThrow(/potentially dangerous code/);
    });

    it('should block functions with constructor bypass', () => {
      // This is a common bypass for simple string checks
      const dangerous = function() { return []["filter"]["constructor"]("alert(1)")(); };
      expect(() => validateEventHandler(dangerous)).toThrow(/potentially dangerous code/);
    });

    it('should block functions with atob', () => {
      const dangerous = () => atob('YWxlcnQoMSk=');
      expect(() => validateEventHandler(dangerous)).toThrow(/potentially dangerous code/);
    });
  });
});
