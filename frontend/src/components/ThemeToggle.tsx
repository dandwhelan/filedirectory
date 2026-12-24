import { useEffect, useRef } from "react";

declare global {
  interface Window {
    // public/look.js, loaded in the head of index.html.
    Look?: { picker: () => HTMLElement };
  }
}

// The same list of colours as the file browser has.
export function ThemeToggle() {
  const place = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const picker = window.Look?.picker();
    if (picker) place.current?.append(picker);
    return () => picker?.remove();
  }, []);
  return <div ref={place} className="look-place" />;
}
