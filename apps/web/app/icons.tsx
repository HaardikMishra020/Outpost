/** Small stroke icons, drawn inline so the page needs nothing from elsewhere. Decorative unless labelled by their button. */

type P = { size?: number };
const svg = (size: number, children: React.ReactNode, strokeWidth = 1.8) => (
  <svg
    aria-hidden="true"
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth={strokeWidth}
    strokeLinecap="round"
    strokeLinejoin="round"
  >
    {children}
  </svg>
);

/** Outpost's mark: a beacon on a mast, sending out signal. */
export const Beacon = ({ size = 18 }: P) =>
  svg(
    size,
    <>
      <path d="M12 21V10" />
      <path d="M8 21h8" />
      <path d="m9 10 3-6 3 6z" />
      <path d="M5.5 7.5a8 8 0 0 0 0 9" />
      <path d="M18.5 7.5a8 8 0 0 1 0 9" />
    </>,
    2,
  );

export const Logo = ({ size = 30 }: P) => (
  <span className="logo" style={{ width: size, height: size, borderRadius: size * 0.3 }}>
    <Beacon size={Math.round(size * 0.56)} />
  </span>
);

export const ChatIcon = ({ size = 18 }: P) => svg(size, <path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z" />);
export const FolderIcon = ({ size = 18 }: P) => svg(size, <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />);
export const FileIcon = ({ size = 18 }: P) =>
  svg(
    size,
    <>
      <path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
      <path d="M14 3v6h6" />
    </>,
  );
export const ShieldIcon = ({ size = 18 }: P) => svg(size, <path d="M12 3 4 6v6c0 4.5 3.4 8 8 9 4.6-1 8-4.5 8-9V6z" />);
export const SlidersIcon = ({ size = 18 }: P) =>
  svg(
    size,
    <>
      <path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12" />
      <circle cx="16" cy="6" r="2" />
      <circle cx="10" cy="12" r="2" />
      <circle cx="18" cy="18" r="2" />
    </>,
  );
export const PlusIcon = ({ size = 16 }: P) => svg(size, <path d="M12 5v14M5 12h14" />, 2);
export const SignOutIcon = ({ size = 18 }: P) => svg(size, <path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 8l-4 4 4 4M6 12h10" />);
export const SendIcon = ({ size = 20 }: P) => svg(size, <path d="M12 19V5M5 12l7-7 7 7" />, 2);
export const UndoIcon = ({ size = 14 }: P) =>
  svg(
    size,
    <>
      <path d="M9 14 4 9l5-5" />
      <path d="M4 9h10a6 6 0 0 1 0 12h-3" />
    </>,
    2,
  );
export const WandIcon = ({ size = 22 }: P) =>
  svg(
    size,
    <>
      <path d="m4 20 11-11" />
      <path d="m14 5 1-2 1 2 2 1-2 1-1 2-1-2-2-1z" />
    </>,
    1.6,
  );
export const LockIcon = ({ size = 18 }: P) =>
  svg(
    size,
    <>
      <rect x="5" y="11" width="14" height="9" rx="2" />
      <path d="M8 11V8a4 4 0 0 1 8 0v3" />
    </>,
  );
export const MenuIcon = ({ size = 20 }: P) => svg(size, <path d="M4 7h16M4 12h16M4 17h16" />);
export const CloseIcon = ({ size = 18 }: P) => svg(size, <path d="M6 6l12 12M18 6 6 18" />);
export const RefreshIcon = ({ size = 16 }: P) =>
  svg(
    size,
    <>
      <path d="M20 11a8 8 0 0 0-14.8-4M4 4v4h4" />
      <path d="M4 13a8 8 0 0 0 14.8 4M20 20v-4h-4" />
    </>,
  );
export const BackIcon = ({ size = 16 }: P) => svg(size, <path d="M15 18l-6-6 6-6" />);
export const SearchIcon = ({ size = 18 }: P) =>
  svg(
    size,
    <>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.5-3.5" />
    </>,
  );
export const ChevronIcon = ({ size = 14 }: P) => svg(size, <path d="m6 9 6 6 6-6" />, 2);
export const CheckIcon = ({ size = 16 }: P) => svg(size, <path d="m5 12 5 5 9-10" />, 2);
export const WrenchIcon = ({ size = 18 }: P) =>
  svg(size, <path d="M14.7 6.3a4 4 0 0 0 5 5L21 13l-8 8-3-3 6.3-6.3a4 4 0 0 1-5-5L13 5z M4 20l5-5" />);
export const GitIcon = ({ size = 18 }: P) =>
  svg(
    size,
    <>
      <circle cx="6" cy="6" r="2.5" />
      <circle cx="6" cy="18" r="2.5" />
      <circle cx="18" cy="8" r="2.5" />
      <path d="M6 8.5v7M18 10.5c0 4-6 3.5-10.5 6" />
    </>,
  );
export const EyeIcon = ({ size = 16 }: P) =>
  svg(
    size,
    <>
      <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" />
      <circle cx="12" cy="12" r="3" />
    </>,
  );
export const PencilIcon = ({ size = 16 }: P) => svg(size, <path d="M16 3l5 5L8 21H3v-5z M13 6l5 5" />);
export const TrashIcon = ({ size = 16 }: P) => svg(size, <path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13" />);
