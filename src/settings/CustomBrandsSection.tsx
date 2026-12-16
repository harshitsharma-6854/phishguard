import { useState, type ChangeEvent } from 'react';
import { Download, Edit3, Plus, Shield, Trash2, Upload } from 'lucide-react';
import { Badge } from '@/components/Badge';
import { Card } from '@/components/Card';
import {
  previewCustomBrandsImport,
  serializeCustomBrandsExport,
  type CustomBrandsImportPreview,
} from '@/portability/customBrandsPortability';
import { t } from '@/shared/i18n';
import { sendRuntimeMessage } from '@/shared/messages';
import type { CustomBrandEntry } from '@/shared/types';

interface CustomBrandsSectionProps {
  customBrands: CustomBrandEntry[];
  onCustomBrandsChange: (next: CustomBrandEntry[]) => void;
  onStatus?: (message: string) => void;
  onError?: (message: string) => void;
}

function splitCommaList(raw: string): string[] {
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

function downloadJsonFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

export function CustomBrandsSection({
  customBrands,
  onCustomBrandsChange,
  onStatus,
  onError,
}: CustomBrandsSectionProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [brandName, setBrandName] = useState('');
  const [officialDomain, setOfficialDomain] = useState('');
  const [variantsInput, setVariantsInput] = useState('');
  const [aliasesInput, setAliasesInput] = useState('');
  const [description, setDescription] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const [importPreview, setImportPreview] =
    useState<CustomBrandsImportPreview | null>(null);
  const [importMode, setImportMode] = useState<'merge' | 'replace'>('merge');
  const [confirmReplace, setConfirmReplace] = useState(false);

  function resetForm() {
    setEditingId(null);
    setBrandName('');
    setOfficialDomain('');
    setVariantsInput('');
    setAliasesInput('');
    setDescription('');
    setFormError(null);
  }

  function startEditing(entry: CustomBrandEntry) {
    setEditingId(entry.id);
    setBrandName(entry.brandName);
    setOfficialDomain(entry.officialDomain);
    setVariantsInput(entry.commonVariants.join(', '));
    setAliasesInput(entry.aliases.join(', '));
    setDescription(entry.description ?? '');
    setFormError(null);
  }

  async function handleSaveBrand() {
    setFormError(null);
    onError?.('');

    const response = await sendRuntimeMessage({
      type: 'SAVE_CUSTOM_BRAND',
      payload: {
        id: editingId ?? undefined,
        brandName,
        officialDomain,
        commonVariants: splitCommaList(variantsInput),
        aliases: splitCommaList(aliasesInput),
        description: description.trim() || undefined,
      },
    });

    if (!response.ok) {
      const msg = response.error ?? 'Unable to save custom protected brand.';
      setFormError(msg);
      onError?.(msg);
      return;
    }

    onCustomBrandsChange(response.customBrands);
    onStatus?.(
      editingId
        ? `Updated custom protected brand "${brandName.trim()}".`
        : `Added custom protected brand "${brandName.trim()}".`,
    );
    resetForm();
  }

  async function handleToggleEnabled(entry: CustomBrandEntry) {
    const response = await sendRuntimeMessage({
      type: 'TOGGLE_CUSTOM_BRAND',
      payload: { id: entry.id, enabled: !entry.enabled },
    });
    if (response.ok) {
      onCustomBrandsChange(response.customBrands);
      onStatus?.(
        `${entry.brandName} protection ${!entry.enabled ? 'enabled' : 'disabled'}.`,
      );
    }
  }

  async function handleDelete(entry: CustomBrandEntry) {
    const response = await sendRuntimeMessage({
      type: 'DELETE_CUSTOM_BRAND',
      payload: { id: entry.id },
    });
    if (response.ok) {
      if (editingId === entry.id) {
        resetForm();
      }
      onCustomBrandsChange(response.customBrands);
      onStatus?.(`Removed custom protected brand "${entry.brandName}".`);
    }
  }

  function handleExportBrands() {
    const json = serializeCustomBrandsExport(customBrands);
    downloadJsonFile('phishguard-custom-brands-v1.json', json);
    onStatus?.(`Exported ${customBrands.length} custom brand entry/entries.`);
  }

  async function handleImportFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) {
      return;
    }
    const text = await file.text();
    const preview = previewCustomBrandsImport(text, customBrands, { mode: importMode });
    setImportPreview(preview);
    setConfirmReplace(false);
  }

  async function handleApplyImport() {
    if (!importPreview || !importPreview.valid) {
      return;
    }
    if (importMode === 'replace' && !confirmReplace) {
      return;
    }

    const response = await sendRuntimeMessage({
      type: 'IMPORT_CUSTOM_BRANDS',
      payload: {
        brands: importPreview.parsedBrands,
        mode: importMode,
      },
    });
    if (response.ok) {
      onCustomBrandsChange(response.customBrands);
      setImportPreview(null);
      setConfirmReplace(false);
      onStatus?.(
        `Custom brands imported: ${response.addedCount} added, ${response.updatedCount} updated, ${response.skippedCount} skipped.`,
      );
    }
  }

  return (
    <Card
      code="BRANDS // PROTECTED IDENTITY TARGETS"
      title={t('customBrandsTitle')}
      subtitle="Define organization or personal domains to monitor for homoglyph, punycode, subdomain, and combo-squatting impersonation without modifying the built-in catalog."
      action={<Shield aria-hidden="true" className="h-4 w-4 text-primary" />}
    >
      <div className="space-y-4">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleSaveBrand();
          }}
          className="space-y-3 rounded-sm border border-outline-variant bg-surface-container-lowest p-4"
        >
          <div className="flex items-center justify-between gap-2 border-b border-outline-variant/80 pb-2">
            <h3 className="font-headline text-xs font-semibold text-on-surface">
              {editingId ? 'Edit Protected Brand' : 'Add Custom Protected Brand'}
            </h3>
            <span className="font-mono text-[11px] tabular-nums text-outline">
              {customBrands.length} / 50
            </span>
          </div>

          {formError && (
            <div
              role="alert"
              className="rounded-sm border border-error/50 bg-error-container/50 px-3 py-2 text-xs text-on-error-container"
            >
              {formError}
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="custom-brand-name"
                className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-on-surface-variant"
              >
                Brand Display Name *
              </label>
              <input
                id="custom-brand-name"
                type="text"
                placeholder="e.g. Acme Corporate"
                value={brandName}
                onChange={(e) => setBrandName(e.target.value)}
                className="mt-1 w-full rounded-sm border border-outline-variant bg-surface-container-low px-2.5 py-1.5 text-xs text-on-surface placeholder:text-outline"
                required
              />
            </div>

            <div>
              <label
                htmlFor="custom-brand-domain"
                className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-on-surface-variant"
              >
                Official Domain *
              </label>
              <input
                id="custom-brand-domain"
                type="text"
                placeholder="e.g. acmecorp.com or büro.de"
                value={officialDomain}
                onChange={(e) => setOfficialDomain(e.target.value)}
                className="mt-1 w-full rounded-sm border border-outline-variant bg-surface-container-low px-2.5 py-1.5 font-mono text-xs text-on-surface placeholder:text-outline"
                required
              />
            </div>

            <div>
              <label
                htmlFor="custom-brand-variants"
                className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-on-surface-variant"
              >
                Legitimate Domain Variants (comma-separated)
              </label>
              <input
                id="custom-brand-variants"
                type="text"
                placeholder="e.g. acmelogin.com, acme-cdn.net"
                value={variantsInput}
                onChange={(e) => setVariantsInput(e.target.value)}
                className="mt-1 w-full rounded-sm border border-outline-variant bg-surface-container-low px-2.5 py-1.5 font-mono text-xs text-on-surface placeholder:text-outline"
              />
            </div>

            <div>
              <label
                htmlFor="custom-brand-aliases"
                className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-on-surface-variant"
              >
                Protected Aliases (comma-separated)
              </label>
              <input
                id="custom-brand-aliases"
                type="text"
                placeholder="e.g. acme, acmecorp"
                value={aliasesInput}
                onChange={(e) => setAliasesInput(e.target.value)}
                className="mt-1 w-full rounded-sm border border-outline-variant bg-surface-container-low px-2.5 py-1.5 font-mono text-xs text-on-surface placeholder:text-outline"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="custom-brand-description"
              className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-on-surface-variant"
            >
              Description / Notes (optional)
            </label>
            <input
              id="custom-brand-description"
              type="text"
              placeholder="e.g. Internal SSO portal and corporate identity domains"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="mt-1 w-full rounded-sm border border-outline-variant bg-surface-container-low px-2.5 py-1.5 text-xs text-on-surface placeholder:text-outline"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded bg-primary px-3 py-1.5 text-xs font-semibold text-[#04140D] transition-colors hover:bg-[#34D399]"
            >
              <Plus aria-hidden="true" className="h-3.5 w-3.5" />
              {editingId ? 'Save Changes' : 'Add Protected Brand'}
            </button>
            {editingId && (
              <button
                type="button"
                onClick={resetForm}
                className="rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest"
              >
                Cancel Edit
              </button>
            )}
          </div>
        </form>

        <div>
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface-variant">
              Configured Custom Brands ({customBrands.length})
            </h3>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleExportBrands}
                className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-2.5 py-1 text-[11px] font-semibold text-on-surface hover:bg-surface-container-highest"
              >
                <Download aria-hidden="true" className="h-3.5 w-3.5" />
                Export Custom Brands JSON
              </button>
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-2.5 py-1 text-[11px] font-semibold text-on-surface hover:bg-surface-container-highest">
                <Upload aria-hidden="true" className="h-3.5 w-3.5" />
                <span>Import Custom Brands</span>
                <input
                  type="file"
                  accept="application/json,.json"
                  aria-label="Import Custom Brands JSON"
                  onChange={(e) => void handleImportFile(e)}
                  className="sr-only"
                />
              </label>
            </div>
          </div>

          {importPreview && (
            <div className="mb-3 space-y-2 rounded-sm border border-outline-variant bg-surface-container-lowest p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-headline font-semibold text-on-surface">
                  Custom Brands Import Preview
                </span>
                <button
                  type="button"
                  onClick={() => setImportPreview(null)}
                  className="font-mono text-[11px] text-outline hover:text-on-surface"
                >
                  Close
                </button>
              </div>
              {importPreview.error ? (
                <p className="text-error">{importPreview.error}</p>
              ) : (
                <>
                  <p className="text-on-surface-variant">
                    Valid: <strong className="text-on-surface">{importPreview.validCount}</strong> · Existing matches:{' '}
                    <strong className="text-on-surface">{importPreview.existingMatchCount}</strong> · Duplicates:{' '}
                    <strong className="text-on-surface">{importPreview.duplicateCount}</strong> · Invalid rejected:{' '}
                    <strong className="text-on-surface">{importPreview.invalidCount}</strong>
                  </p>
                  <div className="flex flex-wrap items-center gap-4 text-[11px]">
                    <label className="flex items-center gap-1.5 text-on-surface-variant">
                      <input
                        type="radio"
                        name="custom-brand-import-mode"
                        checked={importMode === 'merge'}
                        onChange={() => {
                          setImportMode('merge');
                          setConfirmReplace(false);
                        }}
                      />
                      <span>Merge with existing custom brands (recommended)</span>
                    </label>
                    <label className="flex items-center gap-1.5 text-error">
                      <input
                        type="radio"
                        name="custom-brand-import-mode"
                        checked={importMode === 'replace'}
                        onChange={() => setImportMode('replace')}
                      />
                      <span>Replace all custom brands</span>
                    </label>
                  </div>
                  {importMode === 'replace' && (
                    <label className="flex items-center gap-1.5 text-[11px] text-warning">
                      <input
                        type="checkbox"
                        checked={confirmReplace}
                        onChange={(e) => setConfirmReplace(e.target.checked)}
                      />
                      <span>Confirm replacing existing custom protected brands</span>
                    </label>
                  )}
                  <button
                    type="button"
                    disabled={importMode === 'replace' && !confirmReplace}
                    onClick={() => void handleApplyImport()}
                    className="rounded bg-primary px-3 py-1 text-xs font-semibold text-[#04140D] hover:bg-[#34D399] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Apply Custom Brands Import
                  </button>
                </>
              )}
            </div>
          )}

          {customBrands.length === 0 ? (
            <p className="rounded-sm border border-dashed border-outline-variant bg-surface-container-lowest px-3 py-3 text-xs text-on-surface-variant">
              No custom protected brands added yet. Built-in curated brand checks remain active.
            </p>
          ) : (
            <ul className="divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
              {customBrands.map((entry) => (
                <li
                  key={entry.id}
                  className="flex flex-wrap items-start justify-between gap-3 p-3 text-xs"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-headline font-semibold text-on-surface">
                        {entry.brandName}
                      </span>
                      <span className="font-mono text-primary">
                        {entry.officialDomain}
                      </span>
                      <Badge tone={entry.enabled ? 'success' : 'neutral'}>
                        {entry.enabled ? 'Enabled' : 'Disabled'}
                      </Badge>
                    </div>
                    <p className="font-mono text-[11px] text-outline">
                      Aliases: {entry.aliases.join(', ') || 'None'} · Variants:{' '}
                      {entry.commonVariants.join(', ') || 'None'}
                    </p>
                    {entry.description && (
                      <p className="text-[11px] text-on-surface-variant">{entry.description}</p>
                    )}
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      role="switch"
                      aria-checked={entry.enabled}
                      aria-label={`Toggle protection for ${entry.brandName}`}
                      onClick={() => void handleToggleEnabled(entry)}
                      className={`rounded-sm border px-2.5 py-1 font-mono text-[11px] font-semibold ${
                        entry.enabled
                          ? 'border-primary/45 bg-primary/15 text-primary'
                          : 'border-outline-variant bg-surface-container-high text-on-surface-variant'
                      }`}
                    >
                      {entry.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                    <button
                      type="button"
                      aria-label={`Edit ${entry.brandName}`}
                      onClick={() => startEditing(entry)}
                      className="rounded-sm border border-outline-variant bg-surface-container-high p-1.5 text-on-surface-variant hover:text-on-surface"
                    >
                      <Edit3 aria-hidden="true" className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete ${entry.brandName}`}
                      onClick={() => void handleDelete(entry)}
                      className="rounded-sm border border-outline-variant bg-surface-container-low p-1.5 text-outline hover:text-error"
                    >
                      <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </Card>
  );
}
