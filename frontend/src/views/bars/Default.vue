<template>
  <header v-if="!isOnlyOffice" :class="['flexbar']" :inert="overlayShown">
    <action
      v-if="!disableNavButtons"
      class="nav-toggle-button"
      icon="close_back"
      :label="$t('general.close')"
      :disabled="isDisabledMultiAction"
      @action="multiAction"
    />
    <div class="search-bar-container"
         v-if="showSearch && !isSearchActive" @click="openSearch" >
      <i class="material-symbols">search</i>
      <input
        type="text"
        id="search-bar-input"
        :placeholder="$t('general.search', { suffix: '...' })"
        readonly
      />
    </div>
    <title v-if="!showSearch" class="topTitle">{{ getTopTitle }}</title>
    <div v-if="showHeaderSwitchView && !disableNavButtons" class="header-actions">
      <action
        v-if="showHiddenToggle"
        class="menu-button"
        :icon="hiddenToggleIcon"
        :label="hiddenToggleLabel"
        @action="onHiddenToggleClick"
        :disabled="hiddenToggleLocked"
      />
      <action
        v-if="showHiddenToggle && privateUnlocked"
        class="menu-button"
        icon="lock_open"
        :label="$t('profileSettings.privateSpaceLock')"
        @action="lockPrivateSpace"
      />
      <action
        class="menu-button"
        :icon="viewIcon"
        :label="viewModeActionLabel"
        @action="switchView"
        :disabled="viewModeChangeLocked"
      />
    </div>
    <template v-else>
      <action
        class="overflow-menu-button"
        :icon="iconName"
        :disabled="noItems || isSidebarFloating"
        @click="toggleOverflow"
      />
    </template>
  </header>
</template>

<script>
import { router } from "@/router";
import { getters, state, mutations } from "@/store";
import Action from "@/components/Action.vue";
import { globalVars } from "@/utils/constants";
import { url } from "@/utils";
import { authApi } from "@/api";
import { notify } from "@/notify";

// Clicking the hidden-files button this many times in a row asks to open the private space.
const PRIVATE_SPACE_CLICKS = 10;
// Clicks closer together than this are counted as one run.
const HIDDEN_CLICK_RUN_MS = 400;
// How often an open private space is reported to the server; well inside its idle limit.
const PRIVATE_SPACE_KEEPALIVE_MS = 60 * 1000;

export default {
  name: "UnifiedHeader",
  components: {
    Action,
  },
  data() {
    return {
      viewModes: ["list", "normal", "icons"],
      hiddenClicks: 0,
      hiddenClickTimer: null,
      privateUnlocked: false,
      privatePaths: {},
      privateEntered: false,
      privateTimer: null,
    };
  },
  mounted() {
    // Restore the lock button after a page reload while the private space is open.
    if (getters.isLoggedIn() && !getters.isShare() && !globalVars.noAuth) {
      authApi.getPrivateSpace().then((status) => this.applyPrivateSpace(status)).catch(() => {});
    }
  },
  beforeUnmount() {
    clearTimeout(this.hiddenClickTimer);
    clearInterval(this.privateTimer);
  },
  watch: {
    // Leaving the private folder locks it; getting back in needs the passkey again.
    insidePrivateSpace(inside) {
      if (inside) {
        this.privateEntered = true;
      } else if (this.privateUnlocked && this.privateEntered) {
        void this.lockPrivateSpace();
      }
    },
  },
  computed: {
    getTopTitle() {
      if (getters.isSettings()) {
        return this.$t("general.settings");
      }
      if (getters.isShare()) {
        if (state.req?.type === "directory" || state.shareInfo?.shareType === "upload") {
          return state.shareInfo?.title;
        }
        return state.req.name;
      }
      const currentTool = getters.currentTool();
      if (currentTool) {
        return currentTool.name;
      }
      return state.req.name;
    },
    disableNavButtons() {
      const isShare = getters.isShare();
      const regularDisabled = globalVars.disableNavButtons && this.isListingView;
      const shareDisabled = isShare && state.shareInfo?.hideNavButtons && getters.currentView() === "listingView";
      const uploadShare = isShare && state.shareInfo?.shareType === "upload"
      return regularDisabled || shareDisabled || uploadShare;
    },
    isOnlyOffice() {
      return getters.currentView() === "onlyOfficeEditor";
    },
    isListingView() {
      return getters.currentView() === "listingView";
    },
    isAdvancedSearchRoute() {
      return (state.route?.path || "") === "/tools/advancedSearch";
    },
    showHeaderSwitchView() {
      return this.isListingView || this.isAdvancedSearchRoute;
    },
    iconName() {
      return getters.currentPromptName() === "OverflowMenu"
        ? "keyboard_arrow_up"
        : "more_vert";
    },
    viewIcon() {
      const icons = {
        list: "view_list",
        compact: "view_list",
        normal: "view_module",
        gallery: "grid_view",
      };
      return icons[getters.viewMode()] || "grid_view";
    },
    isShare() {
      return getters.isShare();
    },
    isSidebarFloating() {
      return getters.isSidebarVisible() && !getters.isStickySidebar();
    },
    noItems() {
      return !state.contextMenuHasItems && !getters.isPreviewView();
    },
    showSearch() {
      return getters.isLoggedIn() && getters.currentView() === "listingView" && !getters.isShare();
    },
    isSearchActive() {
      return state.isSearchActive;
    },
    overlayShown() {
      return state.isSearchActive || getters.currentPromptName() !== "";
    },
    viewModeChangeLocked() {
      return getters.viewModeChangeLocked();
    },
    // Whether the page on screen is a private folder or something inside one.
    insidePrivateSpace() {
      if (!this.privateUnlocked) {
        return false;
      }
      let current = state.route?.path || "";
      try {
        current = decodeURIComponent(current);
      } catch {
        // keep the raw path
      }
      current = current.normalize("NFC").replace(/\/+$/, "");
      return Object.entries(this.privatePaths).some(([source, roots]) =>
        roots.some((root) => {
          const prefix = `/files/${source}${root}`.normalize("NFC").replace(/\/+$/, "");
          return current === prefix || current.startsWith(prefix + "/");
        })
      );
    },
    showHiddenToggle() {
      return this.isListingView && !this.disableNavButtons && getters.isLoggedIn() && !getters.isShare();
    },
    hiddenToggleIcon() {
      return state.user?.showHidden ? "visibility" : "visibility_off";
    },
    hiddenToggleLocked() {
      return !getters.isAdmin() && !!state.enforcedUserDefaults?.listing?.showHidden;
    },
    hiddenToggleLabel() {
      if (this.hiddenToggleLocked) {
        return this.$t("profileSettings.enforcedByAdmin");
      }
      return this.$t("profileSettings.showHiddenFiles");
    },
    viewModeActionLabel() {
      if (this.viewModeChangeLocked) {
        return this.$t("profileSettings.enforcedByAdmin");
      }
      return this.$t("buttons.switchView");
    },
    isDisabledMultiAction() {
      const regularDisabled = getters.isStickySidebar() && getters.multibuttonState() === "menu";
      const shareDisabled = state.shareInfo?.disableSidebar && getters.multibuttonState() === "menu";
      return regularDisabled || shareDisabled;
    },
    showSwitchView() {
      return this.showHeaderSwitchView;
    },
    showSidebarToggle() {
      return getters.currentView() === "listingView";
    },
    req() {
      return state.req;
    },
    isSettings() {
      return getters.isSettings();
    },
  },
  methods: {
    openSearch() {
      if (!state.isSearchActive) {
        mutations.closeHovers();
        mutations.closeSidebar();
        mutations.resetSelected();
        mutations.setSearch(true);
        // this is hear to allow for animation
        setTimeout(() => {
          const resultList = document.getElementById("result-list");
          resultList.classList.add("active");
          document.getElementById("search-input").focus();
        }, 100);
      }
    },
    toggleOverflow() {
      if (getters.currentPromptName() === "OverflowMenu") {
        mutations.closeHovers();
      } else {
        mutations.showPrompt({ name: "OverflowMenu" });
      }
    },
    /** Match StatusBar.adjustViewMode: list vs compact, icons vs gallery from gallery size. */
    resolveViewModeForFamily(baseMode) {
      const size = state.user?.gallerySize ?? 5;
      if (baseMode === "list") {
        return size <= 3 ? "compact" : "list";
      }
      if (baseMode === "icons") {
        return size <= 4 ? "icons" : "gallery";
      }
      return baseMode;
    },
    /** Map concrete viewMode to one of the three switch-view families (list|compact → list, etc.). */
    viewModeCycleIndex(mode) {
      if (mode === "list" || mode === "compact") {
        return 0;
      }
      if (mode === "normal") {
        return 1;
      }
      if (mode === "gallery" || mode === "icons") {
        return 2;
      }
      return 1;
    },
    switchView() {
      mutations.closeHovers();
      const current = getters.viewMode();
      const cycleIndex = this.viewModeCycleIndex(current);
      const nextIndex = (cycleIndex + 1) % this.viewModes.length;
      const baseMode = this.viewModes.at(nextIndex);
      const newViewMode = this.resolveViewModeForFamily(baseMode);
      mutations.updateDisplayPreferences({ viewMode: newViewMode });
      void mutations.updateCurrentUser({ viewMode: newViewMode });
    },
    // A run of clicks is applied as one toggle once it stops, so a run that
    // reaches PRIVATE_SPACE_CLICKS can be taken as the request to open the
    // private space instead.
    onHiddenToggleClick() {
      mutations.closeHovers();
      clearTimeout(this.hiddenClickTimer);
      this.hiddenClicks += 1;
      if (this.hiddenClicks >= PRIVATE_SPACE_CLICKS) {
        this.hiddenClicks = 0;
        void this.openPrivateSpace();
        return;
      }
      this.hiddenClickTimer = setTimeout(() => {
        const toggle = this.hiddenClicks % 2 === 1;
        this.hiddenClicks = 0;
        if (toggle) {
          void this.toggleHidden();
        }
      }, HIDDEN_CLICK_RUN_MS);
    },
    async openPrivateSpace() {
      try {
        let status = await authApi.getPrivateSpace();
        if (!status.configured) {
          return;
        }
        if (!status.unlocked) {
          status = await authApi.unlockPrivateSpace(status);
          if (!status) {
            return; // the prompt was dismissed
          }
        }
        this.applyPrivateSpace(status);
        // Go straight in: the space locks again when the user leaves the folder.
        const [source, roots] = Object.entries(status.paths || {})[0] || [];
        if (source && roots?.length) {
          url.goToItem(source, roots[0]);
        } else {
          mutations.setReload(true);
        }
      } catch (err) {
        notify.showError(err.message || this.$t("profileSettings.privateSpaceUnlockFailed"));
      }
    },
    // While the space is open the server is told the tab is still there; when
    // the tab closes the reports stop and the server locks the space itself.
    applyPrivateSpace(status) {
      clearInterval(this.privateTimer);
      this.privateTimer = null;
      this.privateUnlocked = !!status?.unlocked;
      this.privatePaths = this.privateUnlocked ? status.paths || {} : {};
      if (!this.privateUnlocked) {
        this.privateEntered = false;
        return;
      }
      this.privateEntered = this.privateEntered || this.insidePrivateSpace;
      this.privateTimer = setInterval(async () => {
        // Only the tab that is in the private folder keeps it open. Any other
        // tab of this login stays quiet, so the space locks once that tab is gone.
        if (!this.insidePrivateSpace) {
          return;
        }
        try {
          const latest = await authApi.keepPrivateSpaceOpen();
          if (!latest.unlocked) {
            this.privateSpaceClosed();
          }
        } catch {
          // A failed report is retried on the next tick; the server decides when to lock.
        }
      }, PRIVATE_SPACE_KEEPALIVE_MS);
    },
    // Updates the screen after the space was locked: leaves the private folder
    // if it is open, otherwise reloads the listing so the folder disappears.
    privateSpaceClosed() {
      const wasInside = this.insidePrivateSpace;
      const source = state.req?.source;
      this.applyPrivateSpace({ unlocked: false });
      notify.showSuccessToast(this.$t("profileSettings.privateSpaceLocked"));
      if (wasInside && source) {
        url.goToItem(source, "/");
      } else {
        mutations.setReload(true);
      }
    },
    async lockPrivateSpace() {
      mutations.closeHovers();
      try {
        await authApi.lockPrivateSpace();
      } catch (err) {
        // The screen is closed either way and the keep-alive stops, so the
        // server locks on its own within its idle limit.
        notify.showError(err.message);
      }
      this.privateSpaceClosed();
    },
    async toggleHidden() {
      mutations.closeHovers();
      try {
        await mutations.updateCurrentUser({ showHidden: !state.user?.showHidden });
      } catch {
        return; // updateCurrentUser restored the setting and showed the error
      }
      mutations.setReload(true);
    },
    multiAction() {
      const cv = getters.currentView();

      // Check for unsaved editor changes before navigation
      if (cv === "editor" && state.editor.dirty) {
        this.showSaveBeforeExitPrompt(() => this.performNavigation(cv));
        return;
      }

      this.performNavigation(cv);
    },
    performNavigation(cv) {
      if (cv === "listingView" || ( getters.isShare() && getters.multibuttonState() !== "close") || cv === "tools") {
        mutations.toggleSidebar();
      } else if (cv === "settings" && getters.isMobile()) {
        mutations.toggleSidebar();
      } else {
        mutations.closeHovers();
        if (cv === "settings") {
          if (state.previousHistoryItem?.name) {
            const prev = state.previousHistoryItem;
            mutations.setPreviousHistoryItem(null);
            url.goToItem(prev.source, prev.path, prev, false, prev.isShare);
            return;
          }
          if (state.shareInfo?.hash && state.req?.source === state.shareInfo.hash) {
            url.goToItem(state.shareInfo.hash, state.req.path, {}, false, true);
            return;
          }
          // otherwise navigate to files
          void router.push({ path: "/files" });
          return;
        }
        if (getters.isPreviewView()) {
          if (state.previousHistoryItem?.name) {
            url.goToItem(state.previousHistoryItem.source, state.previousHistoryItem.path, state.previousHistoryItem, false, state.previousHistoryItem.isShare);
            return;
          } else {
            // navigate to parent directory of current url
            const parentPath = url.removeLastDir(state.route.path);
            void router.push({ path: parentPath });
          }
          return;
        }

        router.go(-1);
      }
    },
    showSaveBeforeExitPrompt(onConfirmAction) {
      mutations.showPrompt({
        name: "SaveBeforeExit",
        pinned: true,
        confirm: async () => {
          // Save and exit - trigger the save action
          // If save fails, this will throw and be caught by SaveBeforeExit component
          if (!state.editor.saveHandler) {
            throw new Error("No editor save handler registered");
          }
          await state.editor.saveHandler();
          mutations.setEditorDirty(false);
          onConfirmAction();
        },
        discard: () => {
          // Discard changes and exit
          mutations.setEditorDirty(false);
          onConfirmAction();
        },
        cancel: () => {
          // Keep editing - do nothing
        },
      });
    },
  },
};
</script>

<style scoped>
header button:hover {
  box-shadow: unset !important;
}

header {
  background-color: var(--panel-bg);
  backdrop-filter: var(--panel-blur);
  color: var(--textPrimary);
}

:deep(.action.nav-toggle-button .line),
:deep(.action.menu-button),
:deep(.action.overflow-menu-button) {
  stroke: #546e7a;
  color: #546e7a;
}


/* The hidden-files toggle and the switch-view button sit together at the end of the bar. */
.header-actions {
  display: flex;
  align-items: center;
}

.search-bar-container {
  display: flex;
  align-items: center;
  background-color: color-mix(in srgb, var(--surfaceSecondary) 75%, transparent);
  border-radius: var(--borderRadius);
  padding: 0.5em 0.75em;
  transition: background-color 0.2s ease;
  gap: 0.5em;
  min-width: 35em;
  max-width: 300px;
  flex: 1;
  height: 3em;
  box-sizing: border-box;
}

.search-bar-container:hover {
  filter:brightness(1.15);
}

#search-bar-input {
  background: transparent;
  border: none;
  outline: none;
  color: rgb(255 255 255 / 90%);
  width: 100%;
  font-size: 0.95em;
  user-select: none;
}

@media (width <= 768px) {
  .search-bar-container {
    min-width: unset;
    max-width: 60%;
  }
}

.search-bar-container .material-symbols {
  font-size: 1.25em;
  user-select: none;
}

#search-bar-input::placeholder {
  color: gray;
}

</style>
