import { TaskService, UtilService } from "@nethserver/ns8-ui-lib";
import { mapState } from "vuex";

export default {
  mixins: [TaskService, UtilService],
  data: () => ({
    config: null,
    busy: false,
    taskError: "",
    fieldErrors: {},
    cancelScannerTask: null,
  }),
  computed: {
    ...mapState(["core", "instanceName"]),
    endpoint() {
      return this.config && this.config.configured
        ? `https://${this.config.tls_name}:${this.config.port}/v1/scan`
        : "";
    },
  },
  beforeDestroy() {
    if (this.cancelScannerTask) this.cancelScannerTask();
  },
  methods: {
    async readConfiguration() {
      const result = await this.runScannerTask("get-configuration", {});
      if (result) this.config = result.output;
    },
    runScannerTask(action, data) {
      this.busy = true;
      this.taskError = "";
      this.fieldErrors = {};
      const eventId = this.getUuid();
      const events = this.core.$root;
      return new Promise((resolve) => {
        const event = (name) => `${action}-${name}-${eventId}`;
        const finish = (result) => {
          clearTimeout(timeout);
          events.$off(event("completed"), completed);
          events.$off(event("aborted"), failed);
          events.$off(event("validation-failed"), validationFailed);
          this.cancelScannerTask = null;
          this.busy = false;
          resolve(result);
        };
        const completed = (context, result) => finish(result);
        const failed = () => {
          this.taskError = this.$t("scanner.task_failed");
          finish(null);
        };
        const validationFailed = (errors) => {
          for (const { parameter, error } of errors) {
            const key = `scanner.${error}`;
            this.$set(
              this.fieldErrors,
              parameter,
              this.$te(key, "en")
                ? this.$t(key)
                : this.$t("error.validation_error")
            );
          }
          this.taskError =
            this.fieldErrors.action || this.$t("error.validation_error");
          finish(null);
          if (errors.length) this.focusElement(errors[0].parameter);
        };
        const timeout = setTimeout(failed, 90000);
        this.cancelScannerTask = () => finish(null);
        events.$once(event("completed"), completed);
        events.$once(event("aborted"), failed);
        events.$once(event("validation-failed"), validationFailed);
        this.createModuleTaskForApp(this.instanceName, {
          action,
          data,
          extra: {
            eventId,
            title: this.$t("action." + action),
            isNotificationHidden: true,
          },
        }).catch(() => {
          if (this.cancelScannerTask) failed();
        });
      });
    },
  },
};
