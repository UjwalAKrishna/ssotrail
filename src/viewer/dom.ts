type Child = Node | string | null | undefined | false;

type Props = Record<string, string | boolean | ((event: Event) => void)>;

/**
 * Creates an element. Text always becomes a text node, so nothing in a trace can turn into markup.
 * `on...` props are event listeners, `true` sets an empty attribute, `false` leaves it out.
 */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Props = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (typeof value === "function")
      element.addEventListener(name.slice(2), value);
    else if (value === true) element.setAttribute(name, "");
    else if (value !== false) element.setAttribute(name, value);
  }
  for (const child of children) if (child) element.append(child);
  return element;
}

/** Text in which masked values stand out. */
export function maskedText(text: string): DocumentFragment {
  const fragment = document.createDocumentFragment();
  for (const part of text.split(/(MASKED-[0-9a-f]{8})/)) {
    if (part.startsWith("MASKED-"))
      fragment.append(h("span", { class: "masked" }, part));
    else if (part !== "") fragment.append(part);
  }
  return fragment;
}
