(() => {
  'use strict';

  const menuButton = document.getElementById('menuToggle');
  const navigation = document.getElementById('mainNav');
  const mobileNavigation = window.matchMedia('(max-width: 850px)');
  const mainContent = document.getElementById('main');
  const skipLink = document.querySelector('.skip-link');

  if (mainContent) {
    mainContent.tabIndex = -1;
    if (skipLink) {
      skipLink.addEventListener('click', () => mainContent.focus());
    }
  }

  if (menuButton && navigation) {
    const navigationLinks = Array.from(navigation.querySelectorAll('a'));

    const setNavigationOpen = (open, { returnFocus = false } = {}) => {
      const shouldOpen = Boolean(open && mobileNavigation.matches);
      navigation.classList.toggle('open', shouldOpen);
      menuButton.setAttribute('aria-expanded', String(shouldOpen));
      menuButton.setAttribute('aria-label', shouldOpen ? 'Close navigation' : 'Open navigation');
      if (returnFocus) menuButton.focus();
    };

    menuButton.addEventListener('click', () => {
      setNavigationOpen(menuButton.getAttribute('aria-expanded') !== 'true');
    });

    navigationLinks.forEach((link) => {
      link.addEventListener('click', (event) => {
        setNavigationOpen(false);

        if (mobileNavigation.matches && event.detail === 0 && link.hash) {
          const destinationId = decodeURIComponent(link.hash.slice(1));
          const destination = document.getElementById(destinationId);
          if (destination) {
            if (!destination.hasAttribute('tabindex')) destination.tabIndex = -1;
            destination.focus({ preventScroll: true });
          } else {
            menuButton.focus();
          }
        }
      });
    });

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && menuButton.getAttribute('aria-expanded') === 'true') {
        setNavigationOpen(false, { returnFocus: true });
      }
    });

    document.addEventListener('click', (event) => {
      if (menuButton.getAttribute('aria-expanded') !== 'true') return;
      if (!navigation.contains(event.target) && !menuButton.contains(event.target)) {
        setNavigationOpen(false);
      }
    });

    const syncNavigationToViewport = () => {
      if (!mobileNavigation.matches) setNavigationOpen(false);
    };

    if (typeof mobileNavigation.addEventListener === 'function') {
      mobileNavigation.addEventListener('change', syncNavigationToViewport);
    } else {
      // Older Safari fallback.
      mobileNavigation.addListener(syncNavigationToViewport);
    }
  }

  const year = document.getElementById('year');
  if (year) year.textContent = String(new Date().getFullYear());

  // Dashboard tabs use automatic activation with the standard arrow/Home/End keys.
  const tabs = Array.from(document.querySelectorAll('.dashboard-tabs [data-dashboard]'));
  const panels = Array.from(document.querySelectorAll('.dashboard-panel[data-panel]'));

  if (tabs.length && panels.length) {
    const panelFor = (tab) => panels.find((panel) => panel.dataset.panel === tab.dataset.dashboard);
    const enabledTabs = tabs.filter((tab) => panelFor(tab));
    const tablist = enabledTabs[0] && enabledTabs[0].closest('[role="tablist"]');

    const activateTab = (selectedTab, moveFocus = false) => {
      if (!selectedTab || !panelFor(selectedTab)) return;

      enabledTabs.forEach((tab) => {
        const selected = tab === selectedTab;
        const panel = panelFor(tab);
        tab.classList.toggle('active', selected);
        tab.setAttribute('aria-selected', String(selected));
        tab.tabIndex = selected ? 0 : -1;
        panel.hidden = !selected;
        panel.classList.toggle('active', selected);
      });

      if (moveFocus) selectedTab.focus();
    };

    if (tablist) tablist.setAttribute('aria-orientation', 'horizontal');

    enabledTabs.forEach((tab) => {
      tab.addEventListener('click', () => activateTab(tab));
      tab.addEventListener('keydown', (event) => {
        const currentIndex = enabledTabs.indexOf(tab);
        let nextIndex;

        switch (event.key) {
          case 'ArrowRight':
            nextIndex = (currentIndex + 1) % enabledTabs.length;
            break;
          case 'ArrowLeft':
            nextIndex = (currentIndex - 1 + enabledTabs.length) % enabledTabs.length;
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
    activateTab(initialTab);
  }

  // This local filter only changes which fictional sample rows are visible.
  const releaseFilter = document.getElementById('releaseFilter');
  const releaseRows = Array.from(document.querySelectorAll('#releaseRows tr[data-status]'));
  const releaseEmpty = document.getElementById('releaseEmpty');

  if (releaseFilter && releaseRows.length) {
    const updateReleaseRows = () => {
      const filter = releaseFilter.value;
      let visibleCount = 0;

      releaseRows.forEach((row) => {
        const visible = filter === 'all' || row.dataset.status === filter;
        row.hidden = !visible;
        if (visible) visibleCount += 1;
      });

      if (releaseEmpty) releaseEmpty.hidden = visibleCount > 0;
    };

    releaseFilter.addEventListener('change', updateReleaseRows);
    updateReleaseRows();
  }

  // Preview controls give a local explanation only; they never submit or save data.
  const toast = document.getElementById('previewToast');
  let toastTimer;

  const showPreviewNotice = (message) => {
    if (!toast || !message) return;
    window.clearTimeout(toastTimer);
    toast.textContent = message;
    toast.hidden = false;
    toastTimer = window.setTimeout(() => {
      toast.hidden = true;
      toast.textContent = '';
    }, 4200);
  };

  document.querySelectorAll('[data-notice]').forEach((control) => {
    control.addEventListener('click', () => showPreviewNotice(control.dataset.notice));
  });
})();
