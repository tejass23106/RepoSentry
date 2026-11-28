import { Link } from "react-router-dom";

export interface BreadcrumbItem {
  label: string;
  to?: string;
}

export function Breadcrumbs({ items }: { items: BreadcrumbItem[] }) {
  return (
    <nav aria-label="Breadcrumb" className="flex flex-wrap items-center gap-1.5 text-xs text-ink-2">
      {items.map((item, index) => {
        const isLast = index === items.length - 1;
        return (
          <span key={index} className="inline-flex items-center gap-1.5">
            {index > 0 && <span aria-hidden="true" className="text-ink-2/60">/</span>}
            {item.to && !isLast ? (
              <Link to={item.to} className="underline hover:text-ink transition-colors">
                {item.label}
              </Link>
            ) : (
              <span className={isLast ? "font-medium text-ink" : ""}>{item.label}</span>
            )}
          </span>
        );
      })}
    </nav>
  );
}
