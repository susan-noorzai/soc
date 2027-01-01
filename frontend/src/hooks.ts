import { useEffect, useState } from "react";
import { request } from "./api";

export type Resource = {
  data: unknown;
  loading: boolean;
  error: string;
};

export function useResource(
  path: string | null,
  revision = 0,
): Resource {
  const [state, setState] = useState<Resource>({
    data: null,
    loading: Boolean(path),
    error: "",
  });

  useEffect(() => {
    if (!path) {
      setState({
        data: null,
        loading: false,
        error: "",
      });
      return;
    }

    const controller = new AbortController();
    let active = true;

    setState({
      data: null,
      loading: true,
      error: "",
    });

    request(path, {
      signal: controller.signal,
    })
      .then((data) => {
        if (active) {
          setState({
            data,
            loading: false,
            error: "",
          });
        }
      })
      .catch((error: unknown) => {
        if (active && !controller.signal.aborted) {
          setState({
            data: null,
            loading: false,
            error:
              error instanceof Error
                ? error.message
                : "Unable to load data",
          });
        }
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [path, revision]);

  return state;
}
