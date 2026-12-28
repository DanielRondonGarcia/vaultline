# Vaultline Control Plane design system

The deployed app uses `src/control_plane/ui/styles/tokens.css`. The separate `src/control_plane/frontend/colors_and_type.css` scaffold is not the source for these Control Plane screens.

## Typography

| Token | Value | Source |
| --- | --- | --- |
| `--font-sans` | `ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif` | `src/control_plane/ui/styles/tokens.css` |
| `--font-mono` | `ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace` | `src/control_plane/ui/styles/tokens.css` |
| `--tracking-normal` | `-0.01em` | `src/control_plane/ui/styles/tokens.css` |

## Spacing

| Token | Value | Source |
| --- | --- | --- |
| `--spacing` | `4px` | `src/control_plane/ui/styles/tokens.css` |

## Radius

| Token | Value | Source |
| --- | --- | --- |
| `--radius` | `8px` | `src/control_plane/ui/styles/tokens.css` |

## Shadows

| Token | Value | Source |
| --- | --- | --- |
| `--shadow-2xs` | `0 1px 2px 0 rgb(0 0 0 / 0.2)` | `src/control_plane/ui/styles/tokens.css` |
| `--shadow-xs` | `0 1px 3px 0 rgb(0 0 0 / 0.3)` | `src/control_plane/ui/styles/tokens.css` |
| `--shadow-sm` | `0 2px 4px -1px rgb(0 0 0 / 0.25), 0 1px 2px -1px rgb(0 0 0 / 0.2)` | `src/control_plane/ui/styles/tokens.css` |
| `--shadow-md` | `0 4px 8px -2px rgb(0 0 0 / 0.3), 0 2px 4px -2px rgb(0 0 0 / 0.2)` | `src/control_plane/ui/styles/tokens.css` |

## Colors

| Token | Value | Source |
| --- | --- | --- |
| `--background` | `#0a0a0a` | `src/control_plane/ui/styles/tokens.css` |
| `--foreground` | `#ededed` | `src/control_plane/ui/styles/tokens.css` |
| `--card` | `#111111` | `src/control_plane/ui/styles/tokens.css` |
| `--card-foreground` | `#ededed` | `src/control_plane/ui/styles/tokens.css` |
| `--muted` | `#1a1a1a` | `src/control_plane/ui/styles/tokens.css` |
| `--muted-foreground` | `#a1a1a1` | `src/control_plane/ui/styles/tokens.css` |
| `--border` | `#262626` | `src/control_plane/ui/styles/tokens.css` |
| `--input` | `#1e1e1e` | `src/control_plane/ui/styles/tokens.css` |
| `--primary` | `#ffffff` | `src/control_plane/ui/styles/tokens.css` |
| `--primary-foreground` | `#0a0a0a` | `src/control_plane/ui/styles/tokens.css` |
| `--secondary` | `#262626` | `src/control_plane/ui/styles/tokens.css` |
| `--secondary-foreground` | `#ededed` | `src/control_plane/ui/styles/tokens.css` |
| `--accent` | `#1a1a1a` | `src/control_plane/ui/styles/tokens.css` |
| `--accent-foreground` | `#fafafa` | `src/control_plane/ui/styles/tokens.css` |
| `--destructive` | `#ff5757` | `src/control_plane/ui/styles/tokens.css` |
| `--sidebar` | `#0a0a0a` | `src/control_plane/ui/styles/tokens.css` |
| `--sidebar-foreground` | `#a1a1a1` | `src/control_plane/ui/styles/tokens.css` |
| `--sidebar-border` | `#262626` | `src/control_plane/ui/styles/tokens.css` |
| `--sidebar-primary` | `#262626` | `src/control_plane/ui/styles/tokens.css` |
| `--sidebar-primary-foreground` | `#fafafa` | `src/control_plane/ui/styles/tokens.css` |
| `--sidebar-accent` | `#1a1a1a` | `src/control_plane/ui/styles/tokens.css` |
| `--sidebar-accent-foreground` | `#fafafa` | `src/control_plane/ui/styles/tokens.css` |
| `--ring` | `#5b5b5b` | `src/control_plane/ui/styles/tokens.css` |
| `--chart-1` | `#4f46e5` | `src/control_plane/ui/styles/tokens.css` |
| `--chart-2` | `#6366f1` | `src/control_plane/ui/styles/tokens.css` |
| `--chart-3` | `#ec4899` | `src/control_plane/ui/styles/tokens.css` |
| `--chart-4` | `#f472b6` | `src/control_plane/ui/styles/tokens.css` |
| `--chart-5` | `#e5e7eb` | `src/control_plane/ui/styles/tokens.css` |
| `--success` | `#4ade80` | `src/control_plane/ui/styles/tokens.css` |
| `--warning` | `#facc15` | `src/control_plane/ui/styles/tokens.css` |

## Components

- Use the card surface and border to group content and the muted surface for table headers.
- Use primary foreground/background for the main action and secondary foreground/background for adjacent actions.
- Pair status colors with a readable label; use the mono token for file contents.
- Keep focus visible, headings aligned, and actions reachable on narrow screens.
