"use client";

import { useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { CheckIcon, ChevronIcon } from "./icons";

export type SelectOption = { value: string; label: string; hint?: string; disabled?: boolean };

/**
 * A dropdown in the app's own style (the browser's own list can't be styled).
 * A button that opens a list box; works with the keyboard (arrows, Home, End,
 * Enter, Escape, typing a letter). The list is placed against the window, so a
 * table that scrolls sideways can't cut it off (it is drawn at the top of the page),
 * and opens upwards near the bottom.
 * `name` adds a hidden field, so it works inside a plain form.
 */
export function Select({
  value,
  options,
  onChange,
  label,
  name,
  disabled,
  icon,
  className = "",
}: {
  value: string;
  options: SelectOption[];
  onChange?: (value: string) => void;
  /** Accessible name when no <label> wraps it. */
  label?: string;
  name?: string;
  disabled?: boolean;
  icon?: ReactNode;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const [pos, setPos] = useState<{ left: number; top?: number; bottom?: number; minWidth: number; maxHeight: number } | null>(null);
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const id = useId();
  const current = options.find((o) => o.value === value);
  const enabled = options.map((o, i) => (o.disabled ? -1 : i)).filter((i) => i >= 0);

  const place = () => {
    const r = button.current?.getBoundingClientRect();
    if (!r) return;
    const below = window.innerHeight - r.bottom - 8;
    const above = r.top - 8;
    const up = below < 220 && above > below;
    setPos({
      left: Math.min(r.left, window.innerWidth - Math.max(r.width, 200) - 8),
      minWidth: r.width,
      ...(up ? { bottom: window.innerHeight - r.top + 6 } : { top: r.bottom + 6 }),
      maxHeight: Math.min(320, up ? above : below),
    });
  };

  const show = () => {
    if (disabled) return;
    const i = options.findIndex((o) => o.value === value);
    setActive(i >= 0 && !options[i]!.disabled ? i : (enabled[0] ?? 0));
    place();
    setOpen(true);
  };
  const close = (focus = true) => {
    setOpen(false);
    if (focus) button.current?.focus();
  };
  const choose = (i: number) => {
    const o = options[i];
    if (!o || o.disabled) return;
    close();
    if (o.value !== value) onChange?.(o.value);
  };

  useLayoutEffect(() => {
    // preventScroll: focusing must not scroll a clipped ancestor (it moved the whole chat area).
    if (open) list.current?.focus({ preventScroll: true });
  }, [open]);

  // Click outside, scrolling or resizing closes it.
  useEffect(() => {
    if (!open) return;
    const outside = (e: Event) => {
      const t = e.target as Node;
      if (!list.current?.contains(t) && !button.current?.contains(t)) close(false);
    };
    const shut = (e: Event) => {
      if (e.type === "scroll" && list.current?.contains(e.target as Node)) return;
      close(false);
    };
    document.addEventListener("pointerdown", outside);
    window.addEventListener("resize", shut);
    window.addEventListener("scroll", shut, true);
    return () => {
      document.removeEventListener("pointerdown", outside);
      window.removeEventListener("resize", shut);
      window.removeEventListener("scroll", shut, true);
    };
  }, [open]);

  useEffect(() => {
    // Keep the highlighted option in view by scrolling the list only, never the page.
    const el = open ? document.getElementById(`${id}-${active}`) : null;
    const box = list.current;
    if (!el || !box) return;
    if (el.offsetTop < box.scrollTop) box.scrollTop = el.offsetTop;
    else if (el.offsetTop + el.offsetHeight > box.scrollTop + box.clientHeight) box.scrollTop = el.offsetTop + el.offsetHeight - box.clientHeight;
  }, [active, open, id]);

  const move = (step: 1 | -1) => {
    const at = enabled.indexOf(active);
    const next = enabled[Math.min(enabled.length - 1, Math.max(0, (at < 0 ? -1 : at) + step))];
    if (next !== undefined) setActive(next);
  };

  const onButtonKey = (e: KeyboardEvent) => {
    if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) {
      e.preventDefault();
      show();
    }
  };
  const onListKey = (e: KeyboardEvent) => {
    const keys: Record<string, () => void> = {
      ArrowDown: () => move(1),
      ArrowUp: () => move(-1),
      Home: () => enabled[0] !== undefined && setActive(enabled[0]),
      End: () => enabled.at(-1) !== undefined && setActive(enabled.at(-1)!),
      Enter: () => choose(active),
      " ": () => choose(active),
      Escape: () => close(),
      Tab: () => close(),
    };
    const run = keys[e.key];
    if (run) {
      if (e.key !== "Tab") e.preventDefault();
      run();
      return;
    }
    if (e.key.length === 1) {
      const k = e.key.toLowerCase();
      const from = enabled.indexOf(active);
      const order = [...enabled.slice(from + 1), ...enabled.slice(0, from + 1)];
      const hit = order.find((i) => options[i]!.label.toLowerCase().startsWith(k));
      if (hit !== undefined) setActive(hit);
    }
  };

  return (
    <>
      <button
        ref={button}
        type="button"
        className={`select ${open ? "open" : ""} ${className}`}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? `${id}-list` : undefined}
        aria-label={label ? `${label}: ${current?.label ?? value}` : undefined}
        disabled={disabled}
        onClick={() => (open ? close() : show())}
        onKeyDown={onButtonKey}
      >
        {icon}
        <span className="select-value">{current?.label ?? value}</span>
        <ChevronIcon />
      </button>
      {name && <input type="hidden" name={name} value={value} />}
      {open &&
        pos &&
        createPortal(
        <ul
          ref={list}
          id={`${id}-list`}
          role="listbox"
          tabIndex={-1}
          className="select-list"
          aria-label={label}
          aria-activedescendant={`${id}-${active}`}
          onKeyDown={onListKey}
          style={{ left: pos.left, top: pos.top, bottom: pos.bottom, minWidth: pos.minWidth, maxHeight: pos.maxHeight }}
        >
          {options.map((o, i) => (
            <li
              key={o.value}
              id={`${id}-${i}`}
              role="option"
              aria-selected={o.value === value}
              aria-disabled={o.disabled || undefined}
              className={`${i === active ? "active" : ""} ${o.disabled ? "disabled" : ""}`}
              onPointerEnter={() => !o.disabled && setActive(i)}
              onClick={() => choose(i)}
            >
              <span className="select-option">
                <span>{o.label}</span>
                {o.hint && <span className="select-hint">{o.hint}</span>}
              </span>
              {o.value === value && <CheckIcon />}
            </li>
          ))}
        </ul>,
          document.body,
        )}
    </>
  );
}
