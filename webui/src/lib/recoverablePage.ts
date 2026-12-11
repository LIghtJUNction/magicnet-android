import { defineAsyncComponent, defineComponent, h, shallowRef, type Component } from "vue";
import PageLoadState from "@/components/ui/PageLoadState.vue";

type PageLoader = () => Promise<{ default: Component }>;

// Keep module imports separate from component instances and native reads.
// A prefetched page can then mount synchronously on its first visit.
const loaded = new WeakMap<PageLoader, Component>();
const loading = new WeakMap<PageLoader, Promise<Component>>();

function resolvePage(loader: PageLoader): Promise<Component> {
  const pending = loading.get(loader);
  if (pending) return pending;
  const promise = loader().then(module => {
    if (loading.get(loader) === promise) loaded.set(loader, module.default);
    return module.default;
  }).finally(() => {
    if (loading.get(loader) === promise) loading.delete(loader);
  });
  loading.set(loader, promise);
  return promise;
}

/** Retry only the failed page. Never reload the WebView or discard other drafts. */
export function createRecoverablePage(loader: PageLoader): Component {
  return defineComponent({
    inheritAttrs: false,
    setup(_props, { attrs, slots }) {
      function createAttempt(): Component {
        return defineAsyncComponent({
          loader: () => resolvePage(loader),
          // Suspense otherwise ignores the component's timeout and error state.
          suspensible: false,
          // preparePage already gives navigation 160ms to resolve in place.
          delay: 0,
          timeout: 20000,
          loadingComponent: PageLoadState,
          errorComponent: defineComponent({
            inheritAttrs: false,
            setup: () => () => h(PageLoadState, {
              failed: true,
              onRetry: () => {
                // A timed-out dynamic import may never settle. Start a fresh attempt.
                loading.delete(loader);
                current.value = createAttempt();
              },
            }),
          }),
        });
      }
      const current = shallowRef(loaded.get(loader) ?? createAttempt());
      return () => h(current.value, attrs, slots);
    },
  });
}

/** A speculative load must not create an unhandled rejection or execute a command. */
export async function prefetchPage(loader: PageLoader): Promise<void> {
  if (loaded.has(loader)) return;
  try { await resolvePage(loader); } catch { /* The visible page provides explicit recovery. */ }
}

/** Keep the old surface visible for a short import, never block a slow or failed page. */
export async function preparePage(loader: PageLoader): Promise<void> {
  if (loaded.has(loader)) return;
  let timer: number | undefined;
  try {
    await Promise.race([
      prefetchPage(loader),
      new Promise<void>(resolve => { timer = window.setTimeout(resolve, 160); }),
    ]);
  } finally {
    window.clearTimeout(timer);
  }
}
