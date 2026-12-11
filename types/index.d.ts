declare module 'claude-code' {
  interface PluginState {
    hushporter: {
      /** What the Studio pane's Vault tab draws (studio-production mirrors this type): lock state, key count, the six
       *  report counts and the worst logins with their fix links. Names, domains and counts only, never a value. */
      health: {
        at: number; bin: string; unlockedUntil: string | null; keys: number; source: string
        checked: string | null; logins: number; total: number; counts: Record<string, number>; skipped: string[]
        top: {
          id: string; title: string; user: string; chips: string[]; change: string | null; guide: string | null; twoFactor: boolean
          del: { url: string; difficulty: string } | null
        }[]
      } | null
    }
  }
}
