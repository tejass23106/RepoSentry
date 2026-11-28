import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, it, expect, vi } from "vitest";
import { Dialog, DialogTrigger, DialogContent, ConfirmDialog } from "../components/ui/Dialog";
import { Toaster, useToast } from "../components/ui/Toast";

// ---- Dialog ----
describe("Dialog (Radix)", () => {
  it("is not visible before it is opened", () => {
    render(
      <Dialog>
        <DialogTrigger>Open</DialogTrigger>
        <DialogContent title="Test dialog">Dialog body</DialogContent>
      </Dialog>
    );
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("opens on trigger click and has correct role and title", async () => {
    const user = userEvent.setup();
    render(
      <Dialog>
        <DialogTrigger>Open</DialogTrigger>
        <DialogContent title="My dialog">Hello</DialogContent>
      </Dialog>
    );
    await user.click(screen.getByRole("button", { name: "Open" }));
    const dialog = screen.getByRole("dialog");
    expect(dialog).toBeInTheDocument();
    expect(screen.getByText("My dialog")).toBeInTheDocument();
  });

  it("closes on Escape key", async () => {
    const user = userEvent.setup();
    render(
      <Dialog>
        <DialogTrigger>Open</DialogTrigger>
        <DialogContent title="Escape test">Content</DialogContent>
      </Dialog>
    );
    await user.click(screen.getByRole("button", { name: "Open" }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("closes on close button click", async () => {
    const user = userEvent.setup();
    render(
      <Dialog>
        <DialogTrigger>Open</DialogTrigger>
        <DialogContent title="Close btn test">Content</DialogContent>
      </Dialog>
    );
    await user.click(screen.getByRole("button", { name: "Open" }));
    await user.click(screen.getByRole("button", { name: "Close dialog" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });
});

// ---- ConfirmDialog ----
describe("ConfirmDialog", () => {
  it("calls onConfirm when the destructive button is clicked", async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();
    render(
      <ConfirmDialog
        open={true}
        onOpenChange={() => {}}
        title="Delete project?"
        description="All scans will be removed."
        confirmLabel="Delete project"
        onConfirm={onConfirm}
      />
    );
    await user.click(screen.getByRole("button", { name: "Delete project" }));
    expect(onConfirm).toHaveBeenCalledOnce();
  });

  it("renders Cancel button that closes without confirming", async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();
    const onOpenChange = vi.fn();
    render(
      <ConfirmDialog
        open={true}
        onOpenChange={onOpenChange}
        title="Delete?"
        description="Permanent."
        confirmLabel="Delete"
        onConfirm={onConfirm}
      />
    );
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onConfirm).not.toHaveBeenCalled();
  });
});

// ---- Toast / Toaster ----
function ToastTestHarness() {
  const { toast } = useToast();
  return (
    <button onClick={() => toast({ title: "Saved", description: "Changes saved.", variant: "success" })}>
      Show toast
    </button>
  );
}

describe("Toaster", () => {
  it("shows a toast when triggered", async () => {
    const user = userEvent.setup();
    render(
      <Toaster>
        <ToastTestHarness />
      </Toaster>
    );
    await user.click(screen.getByRole("button", { name: "Show toast" }));
    await waitFor(() => expect(screen.getByText("Saved")).toBeInTheDocument());
    expect(screen.getByText("Changes saved.")).toBeInTheDocument();
  });
});
