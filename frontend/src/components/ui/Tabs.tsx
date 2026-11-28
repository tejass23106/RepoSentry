/**
 * Tabs built on Radix Tabs. Renders ARIA tablist/tab/tabpanel by construction.
 */
import * as React from "react";
import * as RadixTabs from "@radix-ui/react-tabs";

export const Tabs = RadixTabs.Root;
export const TabsContent = RadixTabs.Content;

export function TabsList({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return (
    <RadixTabs.List
      className={[
        "flex items-end gap-1 border-b border-line",
        className,
      ].join(" ")}
    >
      {children}
    </RadixTabs.List>
  );
}

export function TabsTrigger({ value, children, className = "" }: { value: string; children: React.ReactNode; className?: string }) {
  return (
    <RadixTabs.Trigger
      value={value}
      className={[
        "relative -mb-px px-4 py-2 text-sm font-medium text-ink-2 transition-colors",
        "hover:text-ink",
        "focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand focus-visible:outline-offset-2 rounded-t-md",
        "data-[state=active]:border-b-2 data-[state=active]:border-brand data-[state=active]:text-brand",
        className,
      ].join(" ")}
    >
      {children}
    </RadixTabs.Trigger>
  );
}
