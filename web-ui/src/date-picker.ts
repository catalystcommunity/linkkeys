import { DateTimePicker as Picker } from "@catalystcommunity/date-time-picker";

/** Keep native validation active, but do not show a required error on a
 * new or reset picker. A page refresh can reconnect the same control. */
export class DateTimePicker extends Picker {
  constructor() {
    super();
    this.addEventListener("invalid", () => this.input.setAttribute("aria-invalid", "true"));
  }

  override connectedCallback(): void {
    const showError = this.input.hasAttribute("aria-invalid");
    // The picker validates before its first render. Firefox requires the
    // validation anchor to be a descendant when setValidity runs.
    if (!this.contains(this.input)) this.append(this.input);
    super.connectedCallback();
    if (!showError && this.validationProblem === "value-missing") this.input.removeAttribute("aria-invalid");
  }

  override formResetCallback(): void {
    super.formResetCallback();
    if (this.validationProblem === "value-missing") this.input.removeAttribute("aria-invalid");
  }
}
