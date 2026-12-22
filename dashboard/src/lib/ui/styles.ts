export type ButtonVariant = 'primary' | 'secondary' | 'quiet' | 'subtle' | 'danger' | 'icon';
export type ButtonSize = 'md' | 'sm';

const buttonBase =
	'inline-flex items-center justify-center gap-1.5 rounded-lg border font-medium cursor-pointer select-none transition-[background-color,opacity] duration-150 disabled:opacity-60 disabled:cursor-not-allowed';

const buttonVariants: Record<ButtonVariant, string> = {
	primary:
		'border-transparent bg-primary text-primary-foreground enabled:hover:opacity-90 enabled:active:opacity-80',
	secondary:
		'border-border bg-transparent enabled:hover:bg-interactive-hover enabled:active:bg-interactive-hover',
	quiet:
		'border-transparent bg-transparent text-muted-foreground enabled:hover:bg-interactive-hover enabled:hover:text-foreground enabled:active:bg-interactive-hover',
	subtle:
		'border-transparent bg-interactive-hover text-foreground enabled:hover:opacity-90 enabled:active:opacity-80',
	danger:
		'border-transparent bg-destructive text-destructive-foreground enabled:hover:opacity-90 enabled:active:opacity-80',
	icon: 'grid place-items-center size-8 min-h-0 p-0 border-transparent bg-transparent text-muted-foreground enabled:hover:bg-interactive-hover enabled:hover:text-foreground enabled:active:bg-interactive-hover'
};

const buttonSizes: Record<ButtonSize, string> = {
	md: 'min-h-9 px-3.5 py-1.5 text-sm',
	sm: 'min-h-7 px-2.5 py-0.5 text-xs'
};

const quietSize = 'min-h-8 px-2.5 py-1 text-[13px]';

export function buttonClasses(
	variant: ButtonVariant = 'secondary',
	size: ButtonSize = 'md',
	extra = ''
): string {
	const sizing =
		variant === 'icon'
			? ''
			: (variant === 'quiet' || variant === 'subtle') && size === 'md'
				? quietSize
				: buttonSizes[size];
	return [buttonBase, buttonVariants[variant], sizing, extra].filter(Boolean).join(' ');
}

export const labelClass = 'mt-4 mb-1.5 block text-[13px] font-medium';
export const inputClass =
	'block min-h-[38px] w-full rounded-lg border border-border bg-input px-3 py-2 text-sm placeholder:text-muted-foreground disabled:opacity-50';
export const checkboxLabelClass = 'mt-4 mb-1.5 flex items-center gap-2.5 text-[13px] font-medium';
export const checkboxInputClass = 'm-0 size-4 min-h-4 accent-primary';
export const fieldHintClass = 'my-1.5 text-xs text-muted-foreground';
export const fieldWarningClass = 'my-1.5 text-xs text-primary-text';
export const panelClass = 'overflow-hidden rounded-xl bg-card';
export const settingsCardClass = `${panelClass} p-6`;
export const settingsStackClass =
	'grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(min(100%,28rem),1fr))]';
export const workspaceClass =
	'mx-auto flex w-full max-w-[1180px] flex-1 flex-col px-8 pt-8 pb-6 max-md:p-4';
export const actionsClass = 'mt-5 flex gap-2 max-md:flex-col max-md:[&>button]:w-full';
export const formLinksClass = 'mt-3 flex flex-wrap gap-1';
export const approvalShellClass =
	'm-auto w-full max-w-[630px] px-6 pt-12 pb-18 max-md:px-4 max-md:pt-8 max-md:pb-12';
export const approvalCardClass = `${panelClass} p-8 max-md:px-5 max-md:py-6`;
export const heading1Class =
	'm-0 text-[28px] leading-[1.2] font-semibold tracking-[-0.5px] max-md:text-2xl';
export const heading2Class = 'm-0 mb-3 text-base font-semibold';
export const mutedClass = 'm-0 text-sm leading-[1.6] text-muted-foreground';
export const loadingClass = 'text-sm text-muted-foreground';
