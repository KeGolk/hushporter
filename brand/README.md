# Brand

The Hushporter mark is **Stand-in**: two brackets holding a sealed bar. It is the placeholder an agent sees in
place of a key (`[secret GITHUB_TOKEN]`), and it reads as an H. Ivan chose it on 2026-10-28 (direction A, version
A2 "Block") from the samples in the project thread.

## Files

| File | Use |
| --- | --- |
| `src/mark.svg`, `src/mark-on-dark.svg` | The mark on light and dark grounds |
| `src/menubar-locked.svg`, `src/menubar-unlocked.svg` | Menu bar template images (black, 18 pt); sealed bar when locked, hollow bar when unlocked |
| `src/icon-layer-brackets.svg`, `src/icon-layer-bar.svg` | Layers for Icon Composer (macOS 26 icon with Default, Dark, Clear and Tinted looks) |
| `src/icns-1024.svg` | 824 px tile on the 1024 grid, for the `.icns` used before macOS 26 |
| `src/icon-{default,dark,clear,tinted}.svg` | What each icon look should come out as; a reference for Icon Composer, not an input |
| `src/banner-{dark,light}.svg` | README banner, 1280 x 560 units, exported at 2560 x 1120 |
| `src/social-preview-{dark,light}.svg` | Social preview, 1280 x 640 |
| `tokens.json` | Palette, type, lockup and spacing rules |

The panel drawn inside the banner SVGs is a stand-in for layout. The shipped banners use a real
`hushporter snapshot` render in its place.

## Regenerate

All SVGs come from one script, so geometry and colors live in one place:

```
python3 brand/tools/brand.py
```

Export PNGs on the Mac with librsvg (free, `brew install librsvg`). Text in the banners uses Geist and Geist Mono,
which must be installed first (`brew install --cask font-geist font-geist-mono`), or the export silently falls back:

```
rsvg-convert -w 2560 brand/src/banner-dark.svg -o assets/banner-dark.png
rsvg-convert -w 1280 brand/src/social-preview-dark.svg -o assets/social-preview-dark.png
```

## Rules

- Copper marks the sealed value only: the bar and the placeholder chip. Never the brackets.
- No shield, padlock, key or keyhole next to or inside the mark.
- Clear space is the bar height on every side. Smallest sizes: 16 px for the mark, 96 px wide for the lockup.
- Inside the app, panels keep the system accent color and SF fonts; brand colors belong to the icon, banners and docs.
