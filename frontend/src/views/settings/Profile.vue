<template>
  <div class="card-title">
    <h2>{{ pageTitle }}</h2>
  </div>
  <div class="card-content">
    <form>
      <div class="card-content">
        <UserProfilePreferences
          v-model="profileSections"
          :enforced="enforcedPreferences"
          :mode="preferencesMode"
          :section-key="sectionKeyProp"
          :show-extension-inputs="showAdvancedProfile"
          show-thumbnail-master
          @change="onPreferenceChange"
          @theme-color="onThemeColor"
        />
      </div>
    </form>
    <div v-if="showPasskeys" class="card-content profile-passkeys">
      <PasskeySettings />
    </div>
    <div v-if="showLoginSessions" class="card-content profile-login-sessions">
      <LoginSessions />
    </div>
    <br />
  </div>
</template>

<script>
import { notify } from "@/notify";
import { mutations, state } from "@/store";
import UserProfilePreferences from "@/components/settings/UserProfilePreferences.vue";
import PasskeySettings from "@/components/settings/PasskeySettings.vue";
import LoginSessions from "@/components/settings/LoginSessions.vue";
import { globalVars, settings } from "@/utils/constants";
import {
  sectionsFromFlatUser,
  applySectionsToFlatUser,
} from "@/utils/userProfileSections.js";

function cloneUser(user) {
  return JSON.parse(
    JSON.stringify(user ?? { preview: {}, permissions: {} })
  );
}

export default {
  name: "profileSettings",
  components: {
    UserProfilePreferences,
    PasskeySettings,
    LoginSessions,
  },
  data() {
    return {
      localuser: { preview: {}, permissions: {} },
    };
  },
  computed: {
    user() {
      return state.user;
    },
    showAdvancedProfile() {
      return !!this.localuser.showAdvancedProfile;
    },
    basicSettings() {
      const activeView = state.activeSettingsView || "";
      if (activeView === "profile-main") return true;
      return activeView.startsWith("profile-") && !this.showAdvancedProfile;
    },
    // Passkeys sit with the account options: on the basic page and on the
    // account section of the advanced profile.
    showPasskeys() {
      if (!globalVars.passkeyAvailable) return false;
      return this.basicSettings || this.activeSectionKey === "accountOptions";
    },
    showLoginSessions() {
      if (globalVars.noAuth) return false;
      return this.basicSettings || this.activeSectionKey === "accountOptions";
    },
    preferencesMode() {
      return this.basicSettings ? "basic" : "full";
    },
    sectionKeyProp() {
      return this.basicSettings ? "" : this.activeSectionKey;
    },
    pageTitle() {
      if (this.basicSettings) {
        return this.profileSettingsLabel();
      }
      return this.activeSectionLabel;
    },
    activeSectionKey() {
      const hash = state.activeSettingsView || "";
      const key = hash.startsWith("profile-") ? hash.slice("profile-".length) : "";
      const isKnownSection = this.profileSectionDefs.some((s) => s.id === key);
      return isKnownSection ? key : "listingOptions";
    },
    activeSectionLabel() {
      const def = this.profileSectionDefs.find((s) => s.id === this.activeSectionKey);
      return def ? this.$t(def.label) : this.profileSettingsLabel();
    },
    profileSectionDefs() {
      return settings.find((setting) => setting.id === 'profile')?.sections || [];
    },
    profileSections: {
      get() {
        return sectionsFromFlatUser(this.localuser);
      },
      set(sections) {
        applySectionsToFlatUser(this.localuser, sections);
      },
    },
    enforcedPreferences() {
      return state.enforcedUserDefaults || {};
    },
  },
  watch: {
    user: {
      deep: true,
      handler(newUser) {
        this.localuser = cloneUser(newUser);
      },
    },
  },
  mounted() {
    this.localuser = cloneUser(state.user);
    void mutations.syncEnforcedUserDefaults();
    if (typeof this.localuser.showToolsInSidebar !== "boolean") {
      this.localuser.showToolsInSidebar = true;
    }
  },
  methods: {
    profileSettingsLabel() {
      return this.$t("general.profileSettings");
    },
    onThemeColor(color) {
      if (color !== "") {
        document.documentElement.style.setProperty("--primaryColor", color);
      }
    },
    onPreferenceChange() {
      void this.updateSettings();
    },
    async updateSettings(event) {
      if (typeof event?.preventDefault === "function") {
        event.preventDefault();
      }
      if (this.localuser.themeColor !== "") {
        document.documentElement.style.setProperty(
          "--primaryColor",
          this.localuser.themeColor
        );
      }
      try {
        const themeChanged = state.user.customTheme !== this.localuser.customTheme;
        await mutations.updateCurrentUser(this.localuser);
        this.localuser = cloneUser(state.user);
        notify.showSuccessToast(this.$t("settings.settingsUpdated"));
        if (themeChanged) {
          setTimeout(() => {
            window.location.reload();
          }, 1000);
        }
      } catch (e) {
        this.localuser = cloneUser(state.user);
        if (state.user.preview) {
          this.localuser.preview = { ...state.user.preview };
        }
        notify.showError(e?.message || e);
      }
    },
  },
};
</script>

<style scoped>
.card-content :deep(.settings-group) {
  margin-bottom: -0.35em;
}

.settings-group {
  padding-top: 0.5em;
}
</style>
