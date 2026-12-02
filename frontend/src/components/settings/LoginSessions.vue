<template>
  <div>
    <h4>{{ $t("profileSettings.loginSessions") }}</h4>
    <p class="description">{{ $t("profileSettings.loginSessionsDescription") }}</p>

    <div v-if="sessions.length > 0" class="session-list">
      <div v-for="session in sessions" :key="session.id" class="session-item">
        <div class="session-info">
          <span class="session-name">
            {{ deviceName(session.userAgent) }}
            <span v-if="session.current" class="session-current">{{ $t("profileSettings.loginSessionCurrent") }}</span>
          </span>
          <span class="session-meta">
            {{ methodLabel(session.method) }}<span v-if="session.ip" class="session-sep">{{ session.ip }}</span>
          </span>
          <span class="session-meta">
            {{ $t("profileSettings.loginSessionSignedIn") }} {{ formatDate(session.createdAt) }}<span class="session-sep">{{ $t("profileSettings.lastUsed") }} {{ formatDate(session.lastSeenAt) }}</span>
          </span>
        </div>
        <button v-if="!session.current" type="button" class="button button--flat button--red" @click="signOut(session)">
          {{ $t("general.logout") }}
        </button>
      </div>
    </div>
    <div v-else class="session-empty">
      {{ loadFailed ? $t("profileSettings.loginSessionsLoadFailed") : $t("profileSettings.loginSessionsEmpty") }}
    </div>

    <button v-if="otherSessions.length > 0" type="button" class="button button--block" @click="signOutOthers">
      {{ $t("profileSettings.loginSessionsSignOutOthers") }}
    </button>
  </div>
</template>

<script>
import { notify } from "@/notify";
import { mutations } from "@/store";
import { authApi } from "@/api";

export default {
  name: "loginSessions",
  data() {
    return {
      sessions: [],
      loadFailed: false,
    };
  },
  computed: {
    otherSessions() {
      return this.sessions.filter((session) => !session.current);
    },
  },
  mounted() {
    this.load();
  },
  methods: {
    async load() {
      try {
        this.sessions = (await authApi.listLoginSessions()) || [];
        this.loadFailed = false;
      } catch {
        this.loadFailed = true;
      }
    },
    formatDate(timestamp) {
      if (!timestamp) return "";
      return new Date(timestamp * 1000).toLocaleString(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
      });
    },
    // Reduces a user agent string to "browser · operating system".
    deviceName(userAgent) {
      const ua = userAgent || "";
      const browsers = [
        ["Edg/", "Edge"],
        ["EdgiOS/", "Edge"],
        ["OPR/", "Opera"],
        ["SamsungBrowser/", "Samsung Internet"],
        ["Whale/", "Whale"],
        ["Firefox/", "Firefox"],
        ["FxiOS/", "Firefox"],
        ["CriOS/", "Chrome"],
        ["Chrome/", "Chrome"],
        ["Safari/", "Safari"],
      ];
      const systems = [
        ["iPhone", "iPhone"],
        ["iPad", "iPad"],
        ["Android", "Android"],
        ["Windows", "Windows"],
        ["Mac OS X", "macOS"],
        ["CrOS", "ChromeOS"],
        ["Linux", "Linux"],
      ];
      const browser = browsers.find(([token]) => ua.includes(token))?.[1];
      const system = systems.find(([token]) => ua.includes(token))?.[1];
      const parts = [browser, system].filter(Boolean);
      return parts.length > 0 ? parts.join(" · ") : this.$t("profileSettings.loginSessionUnknownDevice");
    },
    methodLabel(method) {
      const key = {
        oidc: "profileSettings.loginSessionMethodOidc",
        passkey: "profileSettings.loginSessionMethodPasskey",
        password: "profileSettings.loginSessionMethodPassword",
        "password+passkey": "profileSettings.loginSessionMethodPasswordPasskey",
      }[method];
      return key ? this.$t(key) : this.$t("profileSettings.loginSessionMethodUnknown");
    },
    confirm(body, action) {
      mutations.showPrompt({
        name: "generic",
        props: {
          title: this.$t("general.logout"),
          body,
          buttons: [
            {
              label: this.$t("general.cancel"),
              className: "button--grey",
              action: () => mutations.closeTopPrompt(),
            },
            {
              label: this.$t("general.logout"),
              className: "button--red",
              action: async () => {
                mutations.closeTopPrompt();
                try {
                  await action();
                  notify.showSuccessToast(this.$t("profileSettings.loginSessionSignedOut"));
                } catch (err) {
                  notify.showError(err.message || this.$t("profileSettings.loginSessionSignOutFailed"));
                }
                await this.load();
              },
            },
          ],
        },
      });
    },
    signOut(session) {
      this.confirm(
        this.$t("profileSettings.loginSessionSignOutConfirm", { name: this.deviceName(session.userAgent) }),
        () => authApi.revokeLoginSession(session.id)
      );
    },
    signOutOthers() {
      this.confirm(
        this.$t("profileSettings.loginSessionsSignOutOthersConfirm"),
        () => authApi.revokeOtherLoginSessions()
      );
    },
  },
};
</script>

<style scoped>
.session-list {
  margin-bottom: 1em;
}

.session-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1em;
  padding: 0.5em 0;
  border-bottom: 1px solid var(--borderColor, #ddd);
}

.session-info {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.session-name {
  font-weight: 500;
}

.session-current {
  margin-left: 0.5em;
  padding: 0.1em 0.5em;
  border-radius: 1em;
  font-size: 0.75em;
  font-weight: 400;
  color: var(--background, #fff);
  background: var(--primaryColor);
}

.session-meta {
  font-size: 0.8em;
  color: var(--textSecondary, #888);
}

.session-sep::before {
  content: " · ";
}

.session-empty {
  padding: 1em 0;
  color: var(--textSecondary, #888);
  text-align: center;
}

.description {
  color: var(--textSecondary, #888);
  font-size: 0.9em;
  margin-bottom: 1em;
}
</style>
