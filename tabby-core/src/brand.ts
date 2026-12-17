/**
 * Product name and project links, in one place. The app is a fork of Tabby
 * (https://github.com/Eugeny/tabby, MIT): upstream is credited on the
 * Settings → Application page.
 */
export const BRAND = {
    name: 'Tabby Cloud',
    repoUrl: 'https://github.com/efrathf/tabby',
    /** owner/name, for the GitHub API */
    repo: 'efrathf/tabby',
    upstreamName: 'Tabby',
    upstreamUrl: 'https://github.com/Eugeny/tabby',
} as const

export const BRAND_ISSUES_URL = `${BRAND.repoUrl}/issues/new`
export const BRAND_DISCUSSIONS_URL = `${BRAND.repoUrl}/discussions`
export const BRAND_RELEASES_API = `https://api.github.com/repos/${BRAND.repo}/releases`
