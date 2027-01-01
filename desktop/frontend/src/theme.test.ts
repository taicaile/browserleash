import { describe, expect, it, vi } from 'vitest';
import {
  createThemeController,
  DEFAULT_THEME,
  detectTitlebarPlatform,
  formatThemeToggleView,
  LEGACY_THEME_STORAGE_KEY,
  parseStoredTheme,
  readStoredTheme,
  THEME_STORAGE_KEY,
  toggleThemeMode,
  type StorageLike,
  type ThemeDocumentLike,
} from './theme';

function createMemoryStorage(initial: Record<string, string> = {}): StorageLike & { data: Record<string, string> } {
  const data: Record<string, string> = { ...initial };
  return {
    data,
    getItem(key: string): string | null {
      return Object.prototype.hasOwnProperty.call(data, key) ? data[key] : null;
    },
    setItem(key: string, value: string): void {
      data[key] = value;
    },
  };
}

function createFakeDocument(): {
  doc: ThemeDocumentLike;
  metaContent: () => string;
  buttonAttrs: Record<string, string>;
  buttonDataset: Record<string, string | undefined>;
} {
  let metaValue = 'light';
  const buttonAttrs: Record<string, string> = {};
  const buttonDataset: Record<string, string | undefined> = {};

  const doc: ThemeDocumentLike = {
    documentElement: {
      dataset: {},
    },
    querySelector(selector: string) {
      if (selector === 'meta[name="color-scheme"]') {
        return {
          setAttribute(name: string, value: string) {
            if (name === 'content') {
              metaValue = value;
            }
          },
        };
      }
      return null;
    },
    getElementById(id: string) {
      if (id === 'theme-toggle-btn') {
        return {
          setAttribute(name: string, value: string) {
            buttonAttrs[name] = value;
          },
          dataset: buttonDataset,
        };
      }
      return null;
    },
  };

  return {
    doc,
    metaContent: () => metaValue,
    buttonAttrs,
    buttonDataset,
  };
}

describe('Plan A AdGuard Emerald Guard Light default & 1-click theme toggle', () => {
  it('defaults to light theme on first launch even when matchMedia prefers-color-scheme: dark is true', () => {
    const matchMediaMock = vi.fn((query: string) => ({
      matches: query === '(prefers-color-scheme: dark)',
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }));

    const originalWindow = globalThis.window;
    Object.defineProperty(globalThis, 'window', {
      configurable: true,
      value: { matchMedia: matchMediaMock },
    });

    try {
      expect(window.matchMedia('(prefers-color-scheme: dark)').matches).toBe(true);

      const storage = createMemoryStorage();
      const fake = createFakeDocument();
      const ctrl = createThemeController({ storage, doc: fake.doc });

      expect(ctrl.getTheme()).toBe('light');
      expect(DEFAULT_THEME).toBe('light');
      expect(fake.doc.documentElement.dataset.theme).toBe('light');
      expect(fake.metaContent()).toBe('light');
      expect(fake.buttonAttrs['aria-label']).toBe('Switch to dark theme');
      expect(fake.buttonAttrs.title).toBe('Switch to dark theme');
      expect(fake.buttonDataset.themeState).toBe('light');
      expect(storage.getItem(THEME_STORAGE_KEY)).toBeNull();
    } finally {
      Object.defineProperty(globalThis, 'window', {
        configurable: true,
        value: originalWindow,
      });
    }
  });

  it('toggles between light and dark, persists to localStorage under browserleash_theme, and syncs DOM', () => {
    const storage = createMemoryStorage();
    const fake = createFakeDocument();
    const onThemeChange = vi.fn();
    const ctrl = createThemeController({ storage, doc: fake.doc, onThemeChange });

    expect(ctrl.getTheme()).toBe('light');

    const first = ctrl.toggle();
    expect(first).toBe('dark');
    expect(ctrl.getTheme()).toBe('dark');
    expect(storage.getItem(THEME_STORAGE_KEY)).toBe('dark');
    expect(fake.doc.documentElement.dataset.theme).toBe('dark');
    expect(fake.metaContent()).toBe('dark');
    expect(fake.buttonAttrs['aria-label']).toBe('Switch to light theme');
    expect(fake.buttonDataset.themeState).toBe('dark');
    expect(onThemeChange).toHaveBeenLastCalledWith('dark');

    const second = ctrl.toggle();
    expect(second).toBe('light');
    expect(ctrl.getTheme()).toBe('light');
    expect(storage.getItem(THEME_STORAGE_KEY)).toBe('light');
    expect(fake.doc.documentElement.dataset.theme).toBe('light');
    expect(fake.metaContent()).toBe('light');
    expect(fake.buttonAttrs['aria-label']).toBe('Switch to dark theme');
    expect(fake.buttonDataset.themeState).toBe('light');
    expect(onThemeChange).toHaveBeenLastCalledWith('light');
  });

  it('restores saved dark preference and safely falls back to light on invalid or throwing storage', () => {
    const darkStorage = createMemoryStorage({ [THEME_STORAGE_KEY]: 'dark' });
    const fake = createFakeDocument();
    const ctrl = createThemeController({ storage: darkStorage, doc: fake.doc });
    expect(ctrl.getTheme()).toBe('dark');
    expect(fake.doc.documentElement.dataset.theme).toBe('dark');
    expect(fake.metaContent()).toBe('dark');

    expect(parseStoredTheme('dark')).toBe('dark');
    expect(parseStoredTheme('light')).toBe('light');
    expect(parseStoredTheme('system')).toBe('light');
    expect(parseStoredTheme('')).toBe('light');
    expect(parseStoredTheme(null)).toBe('light');
    expect(toggleThemeMode('light')).toBe('dark');
    expect(toggleThemeMode('dark')).toBe('light');
    expect(formatThemeToggleView('light').nextTheme).toBe('dark');
    expect(formatThemeToggleView('dark').nextTheme).toBe('light');

    const throwingStorage: StorageLike = {
      getItem() {
        throw new Error('storage disabled');
      },
      setItem() {
        throw new Error('storage disabled');
      },
    };
    expect(readStoredTheme(throwingStorage)).toBe('light');
    const resilientCtrl = createThemeController({ storage: throwingStorage, doc: fake.doc });
    expect(resilientCtrl.getTheme()).toBe('light');
    expect(resilientCtrl.toggle()).toBe('dark');
  });

  it('handles storage sync events and detects macOS vs non-macOS titlebar platforms', () => {
    const storage = createMemoryStorage();
    const fake = createFakeDocument();
    const ctrl = createThemeController({ storage, doc: fake.doc });

    expect(ctrl.handleStorageChange('unrelated_key', 'dark')).toBeNull();
    expect(ctrl.getTheme()).toBe('light');

    expect(ctrl.handleStorageChange(THEME_STORAGE_KEY, 'dark')).toBe('dark');
    expect(fake.doc.documentElement.dataset.theme).toBe('dark');

    expect(ctrl.handleStorageChange(THEME_STORAGE_KEY, null)).toBe('light');
    expect(fake.doc.documentElement.dataset.theme).toBe('light');

    expect(detectTitlebarPlatform('MacIntel', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)')).toBe('mac');
    expect(detectTitlebarPlatform('', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0)')).toBe('mac');
    expect(detectTitlebarPlatform('Win32', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)')).toBe('other');
    expect(detectTitlebarPlatform('Linux x86_64', 'Mozilla/5.0 (X11; Linux x86_64)')).toBe('other');
  });

  it('reads legacy cdpproxy_theme fallback when browserleash_theme is unset while preferring browserleash_theme', () => {
    const legacyOnly = createMemoryStorage({ [LEGACY_THEME_STORAGE_KEY]: 'dark' });
    expect(readStoredTheme(legacyOnly)).toBe('dark');

    const bothSet = createMemoryStorage({
      [LEGACY_THEME_STORAGE_KEY]: 'dark',
      [THEME_STORAGE_KEY]: 'light',
    });
    expect(readStoredTheme(bothSet)).toBe('light');
  });
});
