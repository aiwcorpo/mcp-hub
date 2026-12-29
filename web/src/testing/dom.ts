/** Visible text of an element with whitespace collapsed, as a user reads it. */
export function text(element: Node): string {
  return (element.textContent ?? '').replace(/\s+/g, ' ').trim();
}

/** The button whose label is exactly `name` (or matches it), as a user would find it. */
export function button(name: string | RegExp, root: ParentNode = document): HTMLButtonElement {
  const found = Array.from(root.querySelectorAll('button')).find((candidate) => {
    const label = text(candidate);
    return typeof name === 'string' ? label === name : name.test(label);
  });
  if (!found) {
    throw new Error(`no button ${String(name)}`);
  }
  return found;
}
