/**
 * Keyboard-navigable dropdown menu built on Radix DropdownMenu.
 */
import * as React from "react";
import * as RadixDropdown from "@radix-ui/react-dropdown-menu";

export const DropdownMenu = RadixDropdown.Root;
export const DropdownMenuTrigger = RadixDropdown.Trigger;

export interface DropdownMenuContentProps {
  children: React.ReactNode;
  align?: "start" | "center" | "end";
  className?: string;
}

export function DropdownMenuContent({ children, align = "end", className = "" }: DropdownMenuContentProps) {
  return (
    <RadixDropdown.Portal>
      <RadixDropdown.Content
        align={align}
        sideOffset={4}
        className={[
          "z-50 min-w-40 overflow-hidden rounded-md border border-line bg-surface",
          "shadow-[0_4px_16px_rgba(0,0,0,.12)]",
          "data-[state=open]:animate-[fade-in_120ms_ease]",
          className,
        ].join(" ")}
      >
        {children}
      </RadixDropdown.Content>
    </RadixDropdown.Portal>
  );
}

export interface DropdownMenuItemProps extends React.ComponentPropsWithoutRef<typeof RadixDropdown.Item> {
  children: React.ReactNode;
}

export function DropdownMenuItem({ children, className = "", ...props }: DropdownMenuItemProps) {
  return (
    <RadixDropdown.Item
      className={[
        "flex cursor-pointer select-none items-center px-4 py-2 text-sm text-ink",
        "hover:bg-subtle focus:bg-subtle focus:outline-none",
        className,
      ].join(" ")}
      {...props}
    >
      {children}
    </RadixDropdown.Item>
  );
}

export function DropdownMenuSeparator() {
  return <RadixDropdown.Separator className="my-1 h-px bg-line" />;
}
