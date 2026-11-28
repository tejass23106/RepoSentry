import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, it, expect, vi } from "vitest";
import { Button } from "../components/ui/Button";
import { IconButton } from "../components/ui/IconButton";
import { Input, Textarea } from "../components/ui/Input";
import { EmptyState } from "../components/ui/EmptyState";
import { ErrorState } from "../components/ui/ErrorState";
import { PageHeader } from "../components/ui/PageHeader";
import { Skeleton } from "../components/ui/Skeleton";
import { Card, CardBody } from "../components/ui/Card";
import { CopyButton } from "../components/ui/CopyButton";

// ---- Button ----
describe("Button", () => {
  it("renders with text and correct role", () => {
    render(<Button>Click me</Button>);
    expect(screen.getByRole("button", { name: "Click me" })).toBeInTheDocument();
  });

  it("is disabled when disabled prop is set", () => {
    render(<Button disabled>Save</Button>);
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("calls onClick when clicked", async () => {
    const user = userEvent.setup();
    const handler = vi.fn();
    render(<Button onClick={handler}>Go</Button>);
    await user.click(screen.getByRole("button", { name: "Go" }));
    expect(handler).toHaveBeenCalledOnce();
  });

  it("is reachable by keyboard", async () => {
    const user = userEvent.setup();
    const handler = vi.fn();
    render(<Button onClick={handler}>Action</Button>);
    screen.getByRole("button", { name: "Action" }).focus();
    await user.keyboard("{Enter}");
    expect(handler).toHaveBeenCalledOnce();
  });

  it("renders destructive variant", () => {
    render(<Button variant="destructive">Delete</Button>);
    const btn = screen.getByRole("button", { name: "Delete" });
    expect(btn.className).toMatch(/sev-critical/);
  });
});

// ---- IconButton ----
describe("IconButton", () => {
  it("requires aria-label", () => {
    render(<IconButton aria-label="Close panel">×</IconButton>);
    expect(screen.getByRole("button", { name: "Close panel" })).toBeInTheDocument();
  });

  it("is disabled when disabled prop is set", () => {
    render(<IconButton aria-label="Remove" disabled>×</IconButton>);
    expect(screen.getByRole("button", { name: "Remove" })).toBeDisabled();
  });
});

// ---- Input ----
describe("Input", () => {
  it("renders with associated label", () => {
    render(
      <>
        <label htmlFor="test-input">Search</label>
        <Input id="test-input" />
      </>
    );
    expect(screen.getByRole("textbox", { name: "Search" })).toBeInTheDocument();
  });

  it("sets aria-invalid when hasError is true", () => {
    render(<Input hasError aria-describedby="err" />);
    expect(screen.getByRole("textbox")).toHaveAttribute("aria-invalid", "true");
  });

  it("accepts user typing", async () => {
    const user = userEvent.setup();
    render(<Input defaultValue="" />);
    const input = screen.getByRole("textbox");
    await user.type(input, "hello");
    expect(input).toHaveValue("hello");
  });
});

// ---- Textarea ----
describe("Textarea", () => {
  it("renders a textarea element", () => {
    render(<Textarea aria-label="Note" />);
    expect(screen.getByRole("textbox", { name: "Note" })).toBeInTheDocument();
  });
});

// ---- EmptyState ----
describe("EmptyState", () => {
  it("renders title and description", () => {
    render(<EmptyState title="No data" description="Add something to get started." />);
    expect(screen.getByText("No data")).toBeInTheDocument();
    expect(screen.getByText("Add something to get started.")).toBeInTheDocument();
  });

  it("renders an action when provided", () => {
    render(<EmptyState title="Empty" action={<button>Add item</button>} />);
    expect(screen.getByRole("button", { name: "Add item" })).toBeInTheDocument();
  });
});

// ---- ErrorState ----
describe("ErrorState", () => {
  it("renders with alert role", () => {
    render(<ErrorState message="Network error" />);
    expect(screen.getByRole("alert")).toHaveTextContent("Network error");
  });

  it("calls onRetry when Retry is clicked", async () => {
    const user = userEvent.setup();
    const retry = vi.fn();
    render(<ErrorState message="Failed to load" onRetry={retry} />);
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledOnce();
  });
});

// ---- PageHeader ----
describe("PageHeader", () => {
  it("renders an h1 with the given title", () => {
    render(<PageHeader title="Projects" />);
    expect(screen.getByRole("heading", { level: 1, name: "Projects" })).toBeInTheDocument();
  });

  it("renders an action", () => {
    render(<PageHeader title="Findings" action={<button>Export</button>} />);
    expect(screen.getByRole("button", { name: "Export" })).toBeInTheDocument();
  });
});

// ---- Skeleton ----
describe("Skeleton", () => {
  it("is aria-hidden (not announced to screen readers)", () => {
    render(<Skeleton className="h-4 w-32" />);
    // aria-hidden means the element is in the DOM but hidden from AT
    const el = document.querySelector("[aria-hidden='true']");
    expect(el).toBeInTheDocument();
  });
});

// ---- Card ----
describe("Card", () => {
  it("renders children", () => {
    render(<Card><CardBody>Content</CardBody></Card>);
    expect(screen.getByText("Content")).toBeInTheDocument();
  });
});

// ---- CopyButton ----
describe("CopyButton", () => {
  it("has an accessible name", () => {
    render(<CopyButton value="abc123" label="SHA" />);
    // Should have a button with accessible name containing "Copy"
    const btn = screen.getByRole("button");
    expect(btn.getAttribute("aria-label")).toMatch(/Copy/i);
  });
});
