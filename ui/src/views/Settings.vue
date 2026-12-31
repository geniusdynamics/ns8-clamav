<template>
  <cv-grid fullWidth>
    <cv-row>
      <cv-column>
        <h2 class="mg-bottom">{{ $t("settings.title") }}</h2>
        <NsInlineNotification
          v-if="taskError"
          kind="error"
          :title="$t('error.error')"
          :description="taskError"
          :showCloseButton="false"
        />
        <NsTile v-if="config" class="mg-bottom">
          <h3>{{ $t("scanner.endpoint_policy") }}</h3>
          <p v-if="endpoint" class="mg-bottom">{{ endpoint }}</p>
          <p v-if="config.certificate_expiry">
            {{ $t("scanner.expires", { date: config.certificate_expiry }) }}
          </p>
          <p class="mg-bottom">{{ $t("scanner.stage_certificate") }}</p>
          <cv-form @submit.prevent="save">
            <NsTextInput
              v-for="field in policyFields"
              :key="field"
              v-model.trim="policy[field]"
              :ref="field"
              :label="$t('scanner.' + field)"
              :invalid-message="fieldErrors[field]"
              :disabled="busy"
              class="mg-bottom"
              required
            />
            <NsButton type="submit" :disabled="busy">
              {{ $t("settings.save") }}
            </NsButton>
          </cv-form>
        </NsTile>
        <NsTile v-if="config">
          <h3>{{ $t("scanner.authorized_consumers") }}</h3>
          <p v-if="!config.consumers.length" class="mg-bottom">
            {{ $t("scanner.no_consumers") }}
          </p>
          <ul class="mg-bottom">
            <li
              v-for="consumer in config.consumers"
              :key="consumer.module_uuid"
            >
              <strong>{{ consumer.module_id }}</strong> ({{
                consumer.module_uuid
              }})
              <NsButton kind="ghost" :disabled="busy" @click="select(consumer)">
                {{ $t("scanner.rotate") }}
              </NsButton>
              <NsButton
                kind="danger--ghost"
                :disabled="busy"
                @click="revoke = consumer"
              >
                {{ $t("scanner.revoke") }}
              </NsButton>
            </li>
          </ul>
          <template
            v-if="config.pending_consumers && config.pending_consumers.length"
          >
            <h4>{{ $t("scanner.pending_consumers") }}</h4>
            <ul class="mg-bottom">
              <li
                v-for="consumer in config.pending_consumers"
                :key="consumer.module_uuid"
              >
                <strong>{{ consumer.module_id }}</strong>
                <NsButton
                  kind="ghost"
                  :disabled="busy"
                  @click="select(consumer)"
                >
                  {{ $t("scanner.reauthorize") }}
                </NsButton>
              </li>
            </ul>
          </template>
          <p class="mg-bottom">{{ $t("scanner.verifier_help") }}</p>
          <cv-form @submit.prevent="grant">
            <NsTextInput
              v-for="field in grantFields"
              :key="field"
              v-model.trim="binding[field]"
              :ref="field"
              :label="$t('scanner.' + field)"
              :invalid-message="fieldErrors[field]"
              :disabled="busy"
              :type="field === 'token_sha256' ? 'password' : 'text'"
              autocomplete="off"
              class="mg-bottom"
              required
            />
            <NsButton type="submit" :disabled="busy">
              {{ $t("scanner.authorize_or_rotate") }}
            </NsButton>
          </cv-form>
        </NsTile>
        <NsDangerDeleteModal
          v-if="revoke"
          :name="revoke.module_id"
          :title="$t('scanner.revoke')"
          :description="
            $t('scanner.revoke_description', { name: revoke.module_id })
          "
          :cancel-label="core.$t('common.cancel')"
          :delete-label="$t('scanner.revoke')"
          :loading="busy"
          @hide="revoke = null"
          @confirmDelete="revokeConsumer"
        />
      </cv-column>
    </cv-row>
  </cv-grid>
</template>

<script>
import scannerPage from "@/scanner-page";

const policyFields = ["tls_name", "max_bytes", "warning_hours", "hard_hours"];
const grantFields = [
  "consumer_module_id",
  "consumer_module_uuid",
  "token_sha256",
];

export default {
  name: "Settings",
  mixins: [scannerPage],
  data: () => ({
    policyFields,
    grantFields,
    policy: {
      tls_name: "",
      max_bytes: "10485760",
      warning_hours: "24",
      hard_hours: "72",
    },
    binding: {
      consumer_module_id: "",
      consumer_module_uuid: "",
      token_sha256: "",
    },
    revoke: null,
  }),
  created() {
    this.refresh();
  },
  methods: {
    async refresh() {
      await this.readConfiguration();
      if (this.config) {
        for (const field of policyFields) {
          this.policy[field] = String(this.config[field] || "");
        }
      }
    },
    async save() {
      const data = { tls_name: this.policy.tls_name };
      for (const field of policyFields.slice(1)) {
        if (!/^\d+$/.test(this.policy[field])) {
          this.$set(this.fieldErrors, field, this.$t("scanner.whole_number"));
          this.focusElement(field);
          return;
        }
        data[field] = Number(this.policy[field]);
      }
      if (await this.runScannerTask("configure-module", data)) {
        await this.refresh();
      }
    },
    select(consumer) {
      this.binding.consumer_module_id = consumer.module_id;
      this.binding.consumer_module_uuid = consumer.module_uuid;
      this.binding.token_sha256 = "";
      this.focusElement("token_sha256");
    },
    async grant() {
      const { consumer_module_id, consumer_module_uuid, token_sha256 } =
        this.binding;
      if (!/^[a-f0-9]{64}$/.test(token_sha256)) {
        this.$set(
          this.fieldErrors,
          "token_sha256",
          this.$t("scanner.invalid_verifier")
        );
        this.focusElement("token_sha256");
        return;
      }
      this.binding.token_sha256 = "";
      if (
        await this.runScannerTask("authorize-scan-consumer", {
          consumer_module_id,
          consumer_module_uuid,
          grant_secret: { token_sha256 },
        })
      ) {
        await this.readConfiguration();
      }
    },
    async revokeConsumer() {
      const consumer_module_uuid = this.revoke.module_uuid;
      this.revoke = null;
      if (
        await this.runScannerTask("revoke-scan-consumer", {
          consumer_module_uuid,
        })
      ) {
        await this.readConfiguration();
      }
    },
  },
};
</script>
