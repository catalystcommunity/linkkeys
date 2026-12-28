// Claim values: the control for each value type, and the bytes on the wire.
// A claim value is UTF-8 text in bytes. The server checks the text against
// the value type (`liblinkkeys::claim_policy::ValueType::validate`): "true"
// or "false" for a bool, YYYY-MM-DD for a date, a whole number for an int.
// User claims and application claims use the same rules.
import { t } from "./i18n";
import { attribute, comboBox, h, nodes, resetFields, textField, yesNoOptions, type Child } from "./dom";
import { ClaimValueType } from "./generated/types.gen";
import { inputType } from "./ui-logic";

export type ValueKind = "bool" | "date" | "text";
export type ValueControl = ZestTextField | ZestComboBox | ZestDateTimePicker;

export function valueKind(datatype: ClaimValueType | undefined): ValueKind {
  if (datatype === ClaimValueType.BOOL) return "bool";
  return inputType(datatype) === "date" ? "date" : "text";
}

/** Give a text field the rules of the value type. A text field has no
 * `number` type, so a number is text with a numeric keyboard and the
 * whole-number rule of a native number input (its default step is 1). */
export function applyTextRules(field: ZestTextField, datatype: ClaimValueType | undefined, maxBytes: number | undefined): void {
  const type = inputType(datatype);
  field.type = type === "number" ? "text" : type;
  attribute(field, "inputmode", type === "number" ? "numeric" : null);
  attribute(field, "pattern", type === "number" ? "-?[0-9]+" : null);
  attribute(field, "maxlength", maxBytes);
}

/** The bytes of a claim value: its UTF-8 text. */
export function encodeClaimValue(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** The text of a claim value, or a short note for a value that is not text. */
export function claimValueText(value: Uint8Array): string {
  try { return new TextDecoder("utf-8", { fatal: true }).decode(value); }
  catch { return t("app.account.binary_value"); }
}

/** A value control that changes with the value type: a yes/no box for a
 * bool, a date picker for a date, and a text field with the type rules for
 * the others. The nodes go after `anchor`, so the control is a direct child
 * of a grid form. Put the anchor in a parent before the first `setType`. */
export class ClaimValueInput {
  readonly anchor = document.createComment("");
  private current: Node[] = [];
  private control?: ValueControl;
  private kind?: ValueKind;

  constructor(private readonly label: string, private readonly name: string) {}

  get value(): string {
    return this.control?.value ?? "";
  }

  clear(): void {
    if (!this.control) return;
    if ("resetValue" in this.control) resetFields(this.control);
    else this.control.formResetCallback();
  }

  /** Show the control for `datatype`. With `clear`, the control is new and
   * empty; otherwise the control and its text stay when the kind is the same. */
  setType(datatype: ClaimValueType | undefined, maxBytes: number | undefined, clear: boolean): void {
    const kind = valueKind(datatype);
    if (!clear && this.control && kind === this.kind) {
      if (kind === "text") applyTextRules(this.control as ZestTextField, datatype, maxBytes);
      return;
    }
    const value = clear ? "" : this.value;
    this.kind = kind;
    if (kind === "bool") {
      const box = comboBox(this.label, yesNoOptions(), { required: true, name: this.name });
      box.value = value;
      this.control = box;
      this.place(box);
    } else if (kind === "date") {
      const picker = h("date-time-picker", { mode: "date", name: this.name, required: true });
      picker.value = value;
      this.control = picker;
      this.place(h("label", null, h("span", null, this.label), picker));
    } else {
      const field = textField(this.label, { required: true, name: this.name, autocomplete: "off" });
      field.value = value;
      applyTextRules(field, datatype, maxBytes);
      this.control = field;
      this.place(field);
    }
  }

  private place(...children: Child[]): void {
    for (const node of this.current) (node as ChildNode).remove();
    this.current = nodes(children);
    this.anchor.after(...this.current);
  }
}
