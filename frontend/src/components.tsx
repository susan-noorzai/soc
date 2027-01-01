import { useMemo, useState } from "react";
import type { FormEvent, ReactNode } from "react";

import {
  label,
  object,
  records,
  redact,
  request,
  valueText,
} from "./api";

import type { Obj } from "./api";
import type { Resource } from "./hooks";

export function Panel({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <section className="panel">
      <h2>{title}</h2>
      {children}
    </section>
  );
}

export function Badge({ value }: { value: unknown }) {
  const text = String(value ?? "unknown");
  const name = text.toLowerCase();

  const tone =
    /critical|failed|rejected|high/.test(name)
      ? "danger"
      : /medium|pending|requested|open/.test(name)
        ? "warning"
        : /success|approved|verified|active|rolled_back|closed/.test(
            name,
          )
          ? "success"
          : "neutral";

  return (
    <span className={`badge badge-${tone}`}>
      {text.replace(/_/g, " ")}
    </span>
  );
}

export function JsonPanel({ data }: { data: unknown }) {
  const entries = Object.entries(
    object(redact(data)),
  );

  if (!entries.length) {
    return (
      <pre className="json">
        {JSON.stringify(redact(data), null, 2)}
      </pre>
    );
  }

  return (
    <dl className="details-grid">
      {entries.map(([key, value]) => (
        <div key={key}>
          <dt>{label(key)}</dt>
          <dd>{valueText(value)}</dd>
        </div>
      ))}
    </dl>
  );
}

export function ResourceState({
  resource,
  children,
}: {
  resource: Resource;
  children: ReactNode;
}) {
  if (resource.loading) {
    return <div className="empty">Loading data...</div>;
  }

  if (resource.error) {
    return (
      <div className="error" role="alert">
        {resource.error}
      </div>
    );
  }

  return <>{children}</>;
}

export function DataTable({
  data,
  preferred = [],
  onSelect,
}: {
  data: unknown;
  preferred?: string[];
  onSelect?: (row: Obj) => void;
}) {
  const [search, setSearch] = useState("");

  const rows = records(data);

  const available = new Set(
    (rows ?? []).flatMap((row) =>
      Object.keys(row),
    ),
  );

  const columns = [
    ...preferred.filter((key) => available.has(key)),
    ...Array.from(available).filter(
      (key) => !preferred.includes(key),
    ),
  ]
    .filter(
      (key) =>
        !/password|token|secret|authorization|api.?key/i.test(
          key,
        ),
    )
    .slice(0, 7);

  const filtered = (rows ?? []).filter((row) =>
    JSON.stringify(redact(row))
      .toLowerCase()
      .includes(search.toLowerCase()),
  );

  if (rows === null) {
    return <JsonPanel data={data} />;
  }

  return (
    <>
      <div className="table-toolbar">
        <input
          aria-label="Search loaded records"
          placeholder="Search loaded records..."
          value={search}
          onChange={(event) =>
            setSearch(event.target.value)
          }
        />
        <span className="muted">
          {filtered.length} of {rows.length} loaded
        </span>
      </div>

      {filtered.length === 0 ? (
        <div className="empty">
          No matching records.
        </div>
      ) : (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                {columns.map((column) => (
                  <th key={column}>
                    {label(column)}
                  </th>
                ))}
                {onSelect && <th>Details</th>}
              </tr>
            </thead>

            <tbody>
              {filtered.map((row, index) => (
                <tr key={`${String(
                  row.id ??
                    row.event_id ??
                    row.alert_id ??
                    index,
                )}-${index}`}>
                  {columns.map((column) => (
                    <td key={column}>
                      {/^(severity|status|role)$/.test(
                        column,
                      ) ? (
                        <Badge value={row[column]} />
                      ) : (
                        <span
                          className="cell"
                          title={valueText(
                            redact(row[column]),
                          )}
                        >
                          {valueText(
                            redact(row[column]),
                          )}
                        </span>
                      )}
                    </td>
                  ))}

                  {onSelect && (
                    <td>
                      <button
                        className="small"
                        onClick={() => onSelect(row)}
                      >
                        View
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

export type Operation = {
  title: string;
  method: string;
  template: string;
  params?: Record<string, string>;
  initial?: Obj;
};

export function getOperation(
  contract: unknown,
  template: string,
  method: string,
): Obj {
  const paths = object(object(contract).paths);
  return object(
    object(paths[template])[method.toLowerCase()],
  );
}

export function resolveSchema(
  contract: unknown,
  value: unknown,
): Obj {
  let schema = object(value);

  if (typeof schema.$ref === "string") {
    const prefix = "#/components/schemas/";

    if (schema.$ref.startsWith(prefix)) {
      const name = schema.$ref.slice(prefix.length);
      const components = object(
        object(contract).components,
      );

      schema = object(
        object(components.schemas)[name],
      );
    }
  }

  if (Array.isArray(schema.anyOf)) {
    const selected = schema.anyOf.find(
      (item) => object(item).type !== "null",
    );

    if (selected) {
      return {
        ...schema,
        ...resolveSchema(contract, selected),
      };
    }
  }

  return schema;
}

type Field = {
  name: string;
  location: "query" | "body" | "root";
  schema: Obj;
  required: boolean;
};

function getFields(
  contract: unknown,
  operation: Obj,
): Field[] {
  const fields: Field[] = [];

  if (Array.isArray(operation.parameters)) {
    for (const parameter of operation.parameters) {
      const entry = object(parameter);

      if (
        entry.in === "query" &&
        typeof entry.name === "string"
      ) {
        fields.push({
          name: entry.name,
          location: "query",
          schema: resolveSchema(
            contract,
            entry.schema,
          ),
          required: entry.required === true,
        });
      }
    }
  }

  const requestBody = object(
    operation.requestBody,
  );

  const content = object(requestBody.content);
  const json = object(content["application/json"]);

  if (json.schema) {
    const schema = resolveSchema(
      contract,
      json.schema,
    );

    const props = object(schema.properties);
    const required = Array.isArray(schema.required)
      ? schema.required
      : [];

    if (Object.keys(props).length) {
      for (const [name, definition] of
        Object.entries(props)) {
        fields.push({
          name,
          location: "body",
          schema: resolveSchema(
            contract,
            definition,
          ),
          required: required.includes(name),
        });
      }
    } else {
      fields.push({
        name: "request_body",
        location: "root",
        schema,
        required: requestBody.required === true,
      });
    }
  }

  return fields;
}

function fieldValue(field: Field, value: string): unknown {
  if (field.schema.type === "boolean") {
    return value === "true";
  }

  if (
    field.schema.type === "integer" ||
    field.schema.type === "number"
  ) {
    const number = Number(value);

    if (!Number.isFinite(number)) {
      throw new Error(
        `${field.name} must be numeric`,
      );
    }

    return number;
  }

  if (
    field.location === "root" ||
    field.schema.type === "array" ||
    field.schema.type === "object"
  ) {
    return JSON.parse(value);
  }

  return value;
}

export function OperationForm({
  contract,
  action,
  onClose,
  onSuccess,
}: {
  contract: unknown;
  action: Operation;
  onClose: () => void;
  onSuccess: () => void;
}) {
  const operation = getOperation(
    contract,
    action.template,
    action.method,
  );

  const fields = useMemo(
    () => getFields(contract, operation),
    [contract, action.template, action.method],
  );

  const [values, setValues] = useState<
    Record<string, string>
  >(() =>
    Object.fromEntries(
      fields.map((field) => {
        const initial =
          action.initial?.[field.name] ??
          field.schema.default;

        return [
          `${field.location}:${field.name}`,
          initial === undefined ||
          initial === null
            ? ""
            : typeof initial === "object"
              ? JSON.stringify(initial)
              : String(initial),
        ];
      }),
    ),
  );

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");

    try {
      let path = action.template;

      for (const [key, value] of
        Object.entries(action.params ?? {})) {
        path = path.replace(
          `{${key}}`,
          encodeURIComponent(value),
        );
      }

      if (path.includes("{")) {
        throw new Error(
          "Missing resource identifier",
        );
      }

      const query = new URLSearchParams();

      let body: unknown =
        fields.some((field) => field.location === "body")
          ? {}
          : undefined;

      for (const field of fields) {
        const raw =
          values[`${field.location}:${field.name}`] ?? "";

        if (!raw && !field.required) continue;

        if (!raw && field.required) {
          throw new Error(
            `${label(field.name)} is required`,
          );
        }

        const value = fieldValue(field, raw);

        if (field.location === "query") {
          query.set(field.name, String(value));
        } else if (field.location === "root") {
          body = value;
        } else {
          (body as Obj)[field.name] = value;
        }
      }

      const suffix = query.toString();

      await request(
        suffix ? `${path}?${suffix}` : path,
        {
          method: action.method,
          body,
        },
      );

      onSuccess();
    } catch (error) {
      setError(
        error instanceof Error
          ? error.message
          : "Operation failed",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop">
      <section
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-label={action.title}
      >
        <h2>{action.title}</h2>

        {!Object.keys(operation).length ? (
          <div className="error">
            This operation is not available
            in the backend contract.
          </div>
        ) : (
          <form onSubmit={submit}>
            {fields.map((field) => {
              const key =
                `${field.location}:${field.name}`;

              const value = values[key] ?? "";

              const options =
                Array.isArray(field.schema.enum)
                  ? field.schema.enum.map(String)
                  : field.schema.type === "boolean"
                    ? ["true", "false"]
                    : null;

              const update = (next: string) =>
                setValues((previous) => ({
                  ...previous,
                  [key]: next,
                }));

              return (
                <label className="field" key={key}>
                  <span>
                    {label(field.name)}
                    {field.required ? " *" : ""}
                  </span>

                  {options ? (
                    <select
                      value={value}
                      required={field.required}
                      onChange={(event) =>
                        update(event.target.value)
                      }
                    >
                      <option value="">Select</option>
                      {options.map((item) => (
                        <option key={item}>
                          {item}
                        </option>
                      ))}
                    </select>
                  ) : field.location === "root" ||
                    field.schema.type === "array" ||
                    field.schema.type === "object" ? (
                    <textarea
                      value={value}
                      required={field.required}
                      placeholder="JSON value"
                      onChange={(event) =>
                        update(event.target.value)
                      }
                    />
                  ) : (
                    <input
                      type={
                        /password/.test(field.name)
                          ? "password"
                          : field.schema.type === "integer" ||
                              field.schema.type === "number"
                            ? "number"
                            : "text"
                      }
                      value={value}
                      required={field.required}
                      minLength={
                        typeof field.schema.minLength === "number"
                          ? field.schema.minLength
                          : undefined
                      }
                      onChange={(event) =>
                        update(event.target.value)
                      }
                    />
                  )}
                </label>
              );
            })}

            {fields.length === 0 && (
              <p>
                Confirm this operation.
              </p>
            )}

            {error && (
              <p className="error" role="alert">
                {error}
              </p>
            )}

            <button
              className="primary"
              disabled={busy}
            >
              {busy ? "Submitting..." : "Confirm"}
            </button>
          </form>
        )}

        <button
          className="secondary"
          disabled={busy}
          onClick={onClose}
        >
          Cancel
        </button>
      </section>
    </div>
  );
}
