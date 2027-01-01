for (const button of document.querySelectorAll<HTMLButtonElement>(".copy")) {
  let reset: number;
  button.addEventListener("click", async () => {
    const code = button.querySelector("code");
    const status = button.querySelector<HTMLElement>('[role="status"]');
    if (!code || !status) return;
    window.clearTimeout(reset);
    try {
      await navigator.clipboard.writeText(code.textContent);
      status.textContent = "Copied";
    } catch {
      const selection = window.getSelection();
      selection?.selectAllChildren(code);
      status.textContent = "Select and copy the text";
    }
    reset = window.setTimeout(() => {
      status.textContent = "";
    }, 2400);
  });
}

for (const list of document.querySelectorAll('[role="tablist"]')) {
  const tabs = Array.from(list.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
  function activate(selected: HTMLButtonElement) {
    for (const tab of tabs) {
      const active = selected === tab;
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
      const panel = document.getElementById(tab.getAttribute("aria-controls") ?? "");
      if (panel) panel.hidden = !active;
    }
  }
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => activate(tab));
    tab.addEventListener("keydown", (event) => {
      const targets: Record<string, number> = {
        ArrowRight: (index + 1) % tabs.length,
        ArrowLeft: (index + tabs.length - 1) % tabs.length,
        Home: 0,
        End: tabs.length - 1,
      };
      const target = tabs[targets[event.key]];
      if (target) {
        event.preventDefault();
        target.focus();
        activate(target);
      }
    });
  });
}
