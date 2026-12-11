# Project Conventions

## UI (`proxifier-ui`)

- **Prefer built-in `gpui-component` (`gpui_kit::component::*`) widgets over custom implementations.**
  - Whenever `gpui-component` / `gpui-kit` already provides a component (such as `Notification` / `WindowExt::push_notification`, `Dialog`, `Select`, `Input`, `Textarea`, `TextView`, `Switch`, `Checkbox`, `Radio`, `Tag`, `Button`, `PopupMenu`, `Tooltip`, etc.), use the library component directly instead of hand-rolling custom overlays, containers, or controls.
  - Only customize via the component's official extension points (e.g., `Notification::content`, `TextView::selectable`, theme tokens) when additional behavior is needed.
