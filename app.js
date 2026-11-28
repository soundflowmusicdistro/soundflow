(() => {
  'use strict';

  const toggle = document.getElementById('menuToggle');
  const nav = document.getElementById('mainNav');

  if (toggle && nav) {
    toggle.setAttribute('aria-controls', nav.id);
    nav.setAttribute('aria-label', 'Main navigation');

    const closeNavigation = ({ returnFocus = false } = {}) => {
      nav.classList.remove('open');
      toggle.setAttribute('aria-expanded', 'false');
      toggle.setAttribute('aria-label', 'Open navigation');
      if (returnFocus) toggle.focus();
    };

    toggle.addEventListener('click', () => {
      const isOpen = toggle.getAttribute('aria-expanded') !== 'true';
      nav.classList.toggle('open', isOpen);
      toggle.setAttribute('aria-expanded', String(isOpen));
      toggle.setAttribute('aria-label', isOpen ? 'Close navigation' : 'Open navigation');
    });

    nav.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', () => closeNavigation());
    });

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && toggle.getAttribute('aria-expanded') === 'true') {
        closeNavigation({ returnFocus: true });
      }
    });

    window.addEventListener('resize', () => {
      if (window.matchMedia('(min-width: 851px)').matches) closeNavigation();
    });
  }

  const year = document.getElementById('year');
  if (year) year.textContent = String(new Date().getFullYear());

  const tabs = Array.from(document.querySelectorAll('.dashboard-tabs [data-dashboard]'));
  const panels = Array.from(document.querySelectorAll('.dashboard-panel[data-panel]'));

  if (tabs.length && panels.length) {
    const panelFor = (tab) => panels.find((panel) => panel.dataset.panel === tab.dataset.dashboard);
    const enabledTabs = tabs.filter(panelFor);

    if (enabledTabs.length) {
      const activateTab = (tab, moveFocus = false) => {
        const selectedPanel = panelFor(tab);
        if (!selectedPanel) return;

        enabledTabs.forEach((item) => {
          const selected = item === tab;
          item.classList.toggle('active', selected);
          item.setAttribute('role', 'tab');
          item.setAttribute('aria-selected', String(selected));
          item.tabIndex = selected ? 0 : -1;

          const panel = panelFor(item);
          if (panel) {
            if (!panel.id) panel.id = `${item.dataset.dashboard}-dashboard`;
            item.setAttribute('aria-controls', panel.id);
            panel.setAttribute('role', 'tabpanel');
            panel.setAttribute('aria-labelledby', item.id);
            panel.hidden = !selected;
            panel.classList.toggle('active', selected);
            if (!panel.hasAttribute('tabindex')) panel.tabIndex = 0;
          }
        });

        if (!tab.id) tab.id = `${tab.dataset.dashboard}-dashboard-tab`;
        selectedPanel.setAttribute('aria-labelledby', tab.id);
        if (moveFocus) tab.focus();
      };

      const tablist = enabledTabs[0].closest('[role="tablist"]');
      if (tablist) tablist.setAttribute('aria-orientation', 'horizontal');

      enabledTabs.forEach((tab, index) => {
        tab.setAttribute('role', 'tab');
        if (!tab.id) tab.id = `${tab.dataset.dashboard}-dashboard-tab`;
        tab.addEventListener('click', () => activateTab(tab));
        tab.addEventListener('keydown', (event) => {
          let nextIndex;
          switch (event.key) {
            case 'ArrowRight':
              nextIndex = (index + 1) % enabledTabs.length;
              break;
            case 'ArrowLeft':
              nextIndex = (index - 1 + enabledTabs.length) % enabledTabs.length;
              break;
            case 'Home':
              nextIndex = 0;
              break;
            case 'End':
              nextIndex = enabledTabs.length - 1;
              break;
            default:
              return;
          }
          event.preventDefault();
          activateTab(enabledTabs[nextIndex], true);
        });
      });

      const initialTab = enabledTabs.find((tab) => tab.getAttribute('aria-selected') === 'true')
        || enabledTabs.find((tab) => tab.classList.contains('active'))
        || enabledTabs[0];
      if (initialTab) activateTab(initialTab);
    }
  }

  // Keep keyboard focus obvious without overriding the site's pointer styling.
  const focusStyles = document.createElement('style');
  focusStyles.textContent = `
    a:focus-visible, button:focus-visible, [role="tab"]:focus-visible {
      outline: 3px solid #49c8ff;
      outline-offset: 3px;
    }
    .dashboard-tabs [role="tab"]:focus-visible { outline-offset: 4px; }
    [hidden] { display: none !important; }
    .muted, small, .hero-note, .status-dot { color: #c0cce0; }
    @media (max-width: 420px) {
      .dashboard-panel, .dash-main, .dash-card, .table-wrap { min-width: 0; max-width: 100%; }
      .table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; }
      .table-wrap table { min-width: 36rem; }
      .nav a, .button { max-width: 100%; }
      .hero-actions .button { white-space: normal; }
    }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        scroll-behavior: auto !important;
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
      }
    }
  `;
  document.head.appendChild(focusStyles);
})();
