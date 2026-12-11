import { ref } from "vue";

// Presentation state only. Opening overrides never writes device configuration.
export const configEditorView = ref<"full" | "overrides">("full");
