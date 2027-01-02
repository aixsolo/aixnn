declare function isMarketingPath(pathname: string | null): boolean;

interface MarketingOptions {
    siteId: string;
    apiUrl?: string;
    nonce?: string;
    openOnLoad?: boolean;
}
/** Attach only to a public marketing page. No tracker, native fallback or indexing. */
declare function mountMarketingChat({ siteId, apiUrl, nonce, openOnLoad }: MarketingOptions): (() => void) | undefined;

export { type MarketingOptions, isMarketingPath, mountMarketingChat };
