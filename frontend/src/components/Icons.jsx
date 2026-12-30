// frontend/src/components/Icons.jsx
// Bespoke architectural geometric SVG icon set (1.5px uniform stroke, zero Lucide dependencies)

const baseProps = (className = 'w-4 h-4') => ({
  viewBox: '0 0 24 24',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 1.5,
  strokeLinecap: 'square',
  strokeLinejoin: 'miter',
  className,
  'aria-hidden': 'true'
});

export function ShieldIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M12 3L19 6V12.5C19 16.8 15.9 20.1 12 21.5C8.1 20.1 5 16.8 5 12.5V6L12 3Z" />
      <path d="M9.5 12L11.2 13.7L15 9.9" />
    </svg>
  );
}

export function AlertIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M12 3.5L21 19.5H3L12 3.5Z" />
      <path d="M12 10V14" />
      <path d="M12 17H12.01" />
    </svg>
  );
}

export function MailIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <rect x="3" y="5" width="18" height="14" />
      <path d="M3 6.5L12 13L21 6.5" />
    </svg>
  );
}

export function LockIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <rect x="5" y="11" width="14" height="10" />
      <path d="M8 11V7.5C8 5.3 9.8 3.5 12 3.5C14.2 3.5 16 5.3 16 7.5V11" />
    </svg>
  );
}

export function UnlockIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <rect x="5" y="11" width="14" height="10" />
      <path d="M8 11V7.5C8 5.3 9.8 3.5 12 3.5C13.8 3.5 15.3 4.7 15.8 6.3" />
    </svg>
  );
}

export function UserIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <circle cx="12" cy="8" r="3.5" />
      <path d="M5 20C5 16.7 8.1 14 12 14C15.9 14 19 16.7 19 20" />
    </svg>
  );
}

export function UsersIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <circle cx="9.5" cy="8.5" r="3" />
      <path d="M3.5 19.5C3.5 16.5 6.2 14 9.5 14C12.8 14 15.5 16.5 15.5 19.5" />
      <circle cx="16.5" cy="9.5" r="2.25" />
      <path d="M16.5 14C18.8 14 20.5 15.8 20.5 18.5" />
    </svg>
  );
}

export function CameraIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M4 8H7.5L9 5.5H15L16.5 8H20V19H4V8Z" />
      <circle cx="12" cy="13.5" r="3.2" />
    </svg>
  );
}

export function FingerprintIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M12 11.5V15.5" />
      <path d="M8.5 17.5C8.5 15.8 8.5 12 8.5 11.5C8.5 9.6 10.1 8 12 8C13.9 8 15.5 9.6 15.5 11.5V16" />
      <path d="M5.5 15.5V11.5C5.5 7.9 8.4 5 12 5C15.6 5 18.5 7.9 18.5 11.5V14.5" />
      <path d="M12 19V20" />
    </svg>
  );
}

export function ChevronLeftIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M15 6L9 12L15 18" />
    </svg>
  );
}

export function UploadIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M12 15V4.5" />
      <path d="M7.5 9L12 4.5L16.5 9" />
      <path d="M4 16.5V19.5H20V16.5" />
    </svg>
  );
}

export function ServerIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <rect x="4" y="4" width="16" height="6" />
      <rect x="4" y="14" width="16" height="6" />
      <path d="M7.5 7H7.51" />
      <path d="M7.5 17H7.51" />
      <path d="M11 7H16.5" />
      <path d="M11 17H16.5" />
    </svg>
  );
}

export function DatabaseIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <ellipse cx="12" cy="6.5" rx="7.5" ry="2.5" />
      <path d="M4.5 6.5V17.5C4.5 18.9 7.9 20 12 20C16.1 20 19.5 18.9 19.5 17.5V6.5" />
      <path d="M4.5 12C4.5 13.4 7.9 14.5 12 14.5C16.1 14.5 19.5 13.4 19.5 12" />
    </svg>
  );
}

export function PlayIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <polygon points="7,5 19,12 7,19" />
    </svg>
  );
}

export function PlusIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M12 5V19" />
      <path d="M5 12H19" />
    </svg>
  );
}

export function TrashIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M4.5 6.5H19.5" />
      <path d="M9.5 6.5V4H14.5V6.5" />
      <path d="M6.5 6.5L7.5 20H16.5L17.5 6.5" />
    </svg>
  );
}

export function CopyIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <rect x="9" y="9" width="11" height="11" />
      <path d="M5 15H4V4H15V5" />
    </svg>
  );
}

export function CheckIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M5 12.5L9.5 17L19 7.5" />
    </svg>
  );
}

export function VoteIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <rect x="4" y="10" width="16" height="10" />
      <path d="M8 10L10.5 4.5H16.5L14 10" />
      <path d="M8.5 15H15.5" />
    </svg>
  );
}

export function ChartIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M4 19.5H20" />
      <path d="M6.5 15V11" />
      <path d="M11.5 15V7" />
      <path d="M16.5 15V9" />
    </svg>
  );
}

export function SettingsIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <circle cx="12" cy="12" r="3" />
      <path d="M12 3.5V6M12 18V20.5M3.5 12H6M18 12H20.5M5.9 5.9L7.7 7.7M16.3 16.3L18.1 18.1M18.1 5.9L16.3 7.7M7.7 16.3L5.9 18.1" />
    </svg>
  );
}

export function LogoutIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M10 4H4.5V20H10" />
      <path d="M15 8L19.5 12L15 16" />
      <path d="M19 12H9" />
    </svg>
  );
}

export function CloseIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M6 6L18 18" />
      <path d="M18 6L6 18" />
    </svg>
  );
}

export function ScanIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M4 8V4H8" />
      <path d="M16 4H20V8" />
      <path d="M20 16V20H16" />
      <path d="M8 20H4V16" />
      <path d="M5 12H19" />
    </svg>
  );
}

export function BriefcaseIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <rect x="3.5" y="7.5" width="17" height="12" />
      <path d="M9 7.5V5H15V7.5" />
      <path d="M3.5 12.5H20.5" />
    </svg>
  );
}

export function DocumentIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M6 3.5H14.5L18.5 7.5V20.5H6V3.5Z" />
      <path d="M14 3.5V8H18.5" />
      <path d="M9 12H15" />
      <path d="M9 15.5H15" />
    </svg>
  );
}

export function KeyIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <circle cx="8" cy="12" r="3.5" />
      <path d="M11.5 12H20.5" />
      <path d="M17.5 12V15.5" />
      <path d="M20.5 12V14.5" />
    </svg>
  );
}

export function ClockIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <circle cx="12" cy="12" r="8" />
      <path d="M12 7.5V12L15 14" />
    </svg>
  );
}

export function DownloadIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M12 4.5V15" />
      <path d="M7.5 10.5L12 15L16.5 10.5" />
      <path d="M4 17V19.5H20V17" />
    </svg>
  );
}

export function LinkIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M10 14L14 10" />
      <path d="M8.5 15.5L6.5 17.5C5.1 18.9 2.9 18.9 1.5 17.5C0.1 16.1 0.1 13.9 1.5 12.5L3.5 10.5" transform="translate(3 -2)" />
      <path d="M15.5 8.5L17.5 6.5C18.9 5.1 18.9 2.9 17.5 1.5C16.1 0.1 13.9 0.1 12.5 1.5L10.5 3.5" transform="translate(-1 2)" />
    </svg>
  );
}

export function WifiIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M4 9.5C8.5 5.5 15.5 5.5 20 9.5" />
      <path d="M7.5 13C10 10.8 14 10.8 16.5 13" />
      <path d="M10.5 16.5C11.4 15.7 12.6 15.7 13.5 16.5" />
      <circle cx="12" cy="19" r="0.75" fill="currentColor" />
    </svg>
  );
}

export function CpuIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <rect x="6.5" y="6.5" width="11" height="11" />
      <rect x="9.5" y="9.5" width="5" height="5" />
      <path d="M9.5 3.5V6.5M14.5 3.5V6.5M9.5 17.5V20.5M14.5 17.5V20.5M3.5 9.5H6.5M3.5 14.5H6.5M17.5 9.5H20.5M17.5 14.5H20.5" />
    </svg>
  );
}

export function SandboxIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <polygon points="12,3.5 20,8 20,16 12,20.5 4,16 4,8" />
      <path d="M4 8L12 12.5L20 8" />
      <path d="M12 12.5V20.5" />
    </svg>
  );
}

export function CommentIcon({ className }) {
  return (
    <svg {...baseProps(className)}>
      <path d="M4 5.5H20V16.5H9L4 20V5.5Z" />
      <path d="M8 9.5H16" />
      <path d="M8 13H13" />
    </svg>
  );
}
