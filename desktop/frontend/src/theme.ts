export type ThemeMode = 'light' | 'dark';

export const THEME_STORAGE_KEY = 'browserleash_theme';
export const LEGACY_THEME_STORAGE_KEY = 'cdpproxy_theme';
export const DEFAULT_THEME: ThemeMode = 'light';

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export interface ThemeToggleView {
  theme: ThemeMode;
  nextTheme: ThemeMode;
  ariaLabel: string;
  title: string;
}

export function parseStoredTheme(raw: unknown): ThemeMode {
  return raw === 'dark' ? 'dark' : DEFAULT_THEME;
}

export function readStoredTheme(storage?: StorageLike | null): ThemeMode {
  const store = storage ?? getBrowserStorage();
  if (!store) {
    return DEFAULT_THEME;
  }
  try {
    const primary = store.getItem(THEME_STORAGE_KEY);
    if (primary !== null) {
      return parseStoredTheme(primary);
    }
    return parseStoredTheme(store.getItem(LEGACY_THEME_STORAGE_KEY));
  } catch {
    return DEFAULT_THEME;
  }
}

export function writeStoredTheme(theme: ThemeMode, storage?: StorageLike | null): boolean {
  const store = storage ?? getBrowserStorage();
  if (!store) {
    return false;
  }
  try {
    store.setItem(THEME_STORAGE_KEY, theme);
    return true;
  } catch {
    return false;
  }
}

export function toggleThemeMode(current: ThemeMode): ThemeMode {
  return current === 'dark' ? 'light' : 'dark';
}

export function formatThemeToggleView(theme: ThemeMode): ThemeToggleView {
  if (theme === 'dark') {
    return {
      theme: 'dark',
      nextTheme: 'light',
      ariaLabel: 'Switch to light theme',
      title: 'Switch to light theme',
    };
  }
  return {
    theme: 'light',
    nextTheme: 'dark',
    ariaLabel: 'Switch to dark theme',
    title: 'Switch to dark theme',
  };
}

export interface ThemeDocumentLike {
  documentElement: {
    dataset: Record<string, string | undefined>;
  };
  querySelector(selector: string): { setAttribute(name: string, value: string): void } | null;
  getElementById(id: string): {
    setAttribute(name: string, value: string): void;
    dataset: Record<string, string | undefined>;
  } | null;
}

export function applyThemeToDocument(theme: ThemeMode, doc?: ThemeDocumentLike | null): ThemeToggleView {
  const view = formatThemeToggleView(theme);
  const targetDoc = doc ?? (typeof document !== 'undefined' ? document : null);
  if (targetDoc) {
    const prevTheme = targetDoc.documentElement.dataset.theme;
    const isThemeSwitch = Boolean(prevTheme && prevTheme !== view.theme);
    if (isThemeSwitch) {
      targetDoc.documentElement.dataset.themeSwitching = '1';
    }
    targetDoc.documentElement.dataset.theme = view.theme;
    const meta = targetDoc.querySelector('meta[name="color-scheme"]');
    if (meta) {
      meta.setAttribute('content', view.theme);
    }
    const btn = targetDoc.getElementById('theme-toggle-btn');
    if (btn) {
      btn.setAttribute('aria-label', view.ariaLabel);
      btn.setAttribute('title', view.title);
      btn.dataset.themeState = view.theme;
    }
    if (isThemeSwitch) {
      // Flush style synchronously so Light <-> Dark switches atomically with zero white-button lag in WKWebView.
      void (targetDoc.documentElement as unknown as { offsetHeight?: number }).offsetHeight;
      delete targetDoc.documentElement.dataset.themeSwitching;
    }
  }
  return view;
}

export interface ThemeControllerOptions {
  storage?: StorageLike | null;
  doc?: ThemeDocumentLike | null;
  onThemeChange?: (theme: ThemeMode) => void;
}

export interface ThemeController {
  getTheme(): ThemeMode;
  setTheme(theme: ThemeMode, persist?: boolean): ThemeMode;
  toggle(): ThemeMode;
  handleStorageChange(key: string | null, newValue: string | null): ThemeMode | null;
}

/**
 * Manages BrowserLeash's explicit Plan A Light default and 1-click Light/Dark toggle.
 * Intentionally ignores OS prefers-color-scheme so first launch is always crisp Light mode.
 */
export function createThemeController(options: ThemeControllerOptions = {}): ThemeController {
  const storage = options.storage ?? getBrowserStorage();
  const doc = options.doc ?? (typeof document !== 'undefined' ? document : null);
  let current: ThemeMode = readStoredTheme(storage);

  const commit = (next: ThemeMode, persist: boolean): ThemeMode => {
    current = parseStoredTheme(next);
    if (persist) {
      writeStoredTheme(current, storage);
    }
    applyThemeToDocument(current, doc);
    options.onThemeChange?.(current);
    return current;
  };

  applyThemeToDocument(current, doc);

  return {
    getTheme(): ThemeMode {
      return current;
    },
    setTheme(theme: ThemeMode, persist = true): ThemeMode {
      return commit(theme, persist);
    },
    toggle(): ThemeMode {
      return commit(toggleThemeMode(current), true);
    },
    handleStorageChange(key: string | null, newValue: string | null): ThemeMode | null {
      if (key !== null && key !== THEME_STORAGE_KEY && key !== LEGACY_THEME_STORAGE_KEY) {
        return null;
      }
      const next = parseStoredTheme(newValue);
      if (next === current) {
        return current;
      }
      return commit(next, false);
    },
  };
}

export function detectTitlebarPlatform(platform?: string, userAgent?: string): 'mac' | 'other' {
  const rawPlatform =
    typeof platform === 'string'
      ? platform
      : typeof navigator !== 'undefined'
        ? navigator.platform ?? ''
        : '';
  const rawUA =
    typeof userAgent === 'string'
      ? userAgent
      : typeof navigator !== 'undefined'
        ? navigator.userAgent ?? ''
        : '';
  if (/mac/i.test(rawPlatform) || /macintosh|mac os x/i.test(rawUA)) {
    return 'mac';
  }
  return 'other';
}

function getBrowserStorage(): StorageLike | null {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      return window.localStorage;
    }
    if (typeof globalThis !== 'undefined' && 'localStorage' in globalThis && globalThis.localStorage) {
      return globalThis.localStorage;
    }
  } catch {
    return null;
  }
  return null;
}
