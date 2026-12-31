<template>
  <cv-grid fullWidth>
    <cv-row>
      <cv-column>
        <h2 class="mg-bottom">{{ $t("status.title") }}</h2>
        <NsInlineNotification
          v-if="taskError"
          kind="error"
          :title="$t('error.error')"
          :description="taskError"
          :showCloseButton="false"
        />
        <NsTile v-if="config" class="mg-bottom">
          <h3>{{ $t("scanner.health") }}</h3>
          <NsTag
            :kind="health.ready ? 'green' : 'red'"
            :label="$t(health.ready ? 'scanner.ready' : 'scanner.unavailable')"
          />
          <NsTag
            v-if="health.stale"
            kind="warm-gray"
            :label="$t('scanner.stale')"
          />
          <p>{{ endpoint || $t("status.not_configured") }}</p>
          <dl>
            <dt>{{ $t("scanner.engine_version") }}</dt>
            <dd>{{ health.engine_version || "—" }}</dd>
            <dt>{{ $t("scanner.database_version") }}</dt>
            <dd>{{ health.database_version || "—" }}</dd>
            <dt>{{ $t("scanner.definition_age") }}</dt>
            <dd>{{ age }}</dd>
            <dt>{{ $t("scanner.freshclam") }}</dt>
            <dd>
              {{ $t("scanner.update_" + (health.update.result || "pending")) }}
            </dd>
            <dt>{{ $t("scanner.authorized_consumers") }}</dt>
            <dd>{{ config.consumers.length }}</dd>
          </dl>
        </NsTile>
        <NsButton kind="secondary" :disabled="busy" @click="readConfiguration">
          {{ $t("scanner.refresh") }}
        </NsButton>
        <NsButton kind="ghost" @click="goToAppPage(instanceName, 'settings')">
          {{ $t("settings.title") }}
        </NsButton>
      </cv-column>
    </cv-row>
  </cv-grid>
</template>

<script>
import scannerPage from "@/scanner-page";

export default {
  name: "Status",
  mixins: [scannerPage],
  computed: {
    health() {
      return this.config ? this.config.health : {};
    },
    age() {
      const seconds = this.health.signature_age_seconds;
      return seconds == null
        ? "—"
        : this.$t("scanner.age_hours", { hours: (seconds / 3600).toFixed(1) });
    },
  },
  created() {
    this.readConfiguration();
  },
};
</script>

<style scoped>
dt {
  margin-top: 0.75rem;
  font-weight: 600;
}
</style>
