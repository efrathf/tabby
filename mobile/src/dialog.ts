import { icon, setEye } from './icons.ts'

/** Small modal dialogs (confirm / prompt). Text is always set via textContent. */

export interface DialogField {
    name: string
    label: string
    secret?: boolean
    value?: string
    placeholder?: string
}

export interface DialogCheckbox {
    name: string
    label: string
    checked?: boolean
}

export interface DialogOptions {
    title: string
    message?: string
    /** Monospace detail block, e.g. a fingerprint */
    code?: string
    danger?: boolean
    fields?: DialogField[]
    checkbox?: DialogCheckbox
    /** One-tap values for the first field (tapping one submits) */
    choices?: string[]
    ok: string
    cancel?: string
}

export interface DialogResult {
    values: Record<string, string>
    checked: boolean
}

/** Resolves with the entered values, or null when cancelled. */
export function dialog (o: DialogOptions): Promise<DialogResult|null> {
    return new Promise(resolve => {
        const overlay = document.createElement('div')
        overlay.className = 'overlay dialog-overlay'
        const box = document.createElement('form')
        box.className = 'dialog' + (o.danger ? ' danger' : '')

        const title = document.createElement('h3')
        title.textContent = o.title
        box.append(title)
        if (o.message) {
            const p = document.createElement('p')
            p.textContent = o.message
            box.append(p)
        }
        if (o.code) {
            const pre = document.createElement('div')
            pre.className = 'code-block'
            pre.textContent = o.code
            box.append(pre)
        }
        const inputs: Record<string, HTMLInputElement> = {}
        for (const f of o.fields ?? []) {
            const label = document.createElement('label')
            label.textContent = f.label
            const input = document.createElement('input')
            input.type = f.secret ? 'password' : 'text'
            input.value = f.value ?? ''
            input.placeholder = f.placeholder ?? ''
            input.autocapitalize = 'off'
            input.spellcheck = false
            inputs[f.name] = input
            if (f.secret) {
                const wrap = document.createElement('div')
                wrap.className = 'secret'
                const eye = document.createElement('button')
                eye.type = 'button'
                eye.className = 'eye'
                setEye(eye, false)
                eye.addEventListener('click', () => {
                    const show = input.type === 'password'
                    input.type = show ? 'text' : 'password'
                    setEye(eye, show)
                })
                wrap.append(input, eye)
                box.append(label, wrap)
            } else {
                box.append(label, input)
            }
        }
        if (o.choices?.length) {
            const row = document.createElement('div')
            row.className = 'choices'
            for (const value of o.choices) {
                const chip = document.createElement('button')
                chip.type = 'button'
                chip.className = 'chip'
                chip.textContent = value
                chip.addEventListener('click', () => {
                    const first = Object.values(inputs)[0]
                    if (first) {
                        first.value = value
                    }
                    if (typeof box.requestSubmit === 'function') {
                        box.requestSubmit()
                    } else {
                        box.dispatchEvent(new Event('submit', { cancelable: true }))
                    }
                })
                row.append(chip)
            }
            box.append(row)
        }
        let checkbox: HTMLInputElement|null = null
        if (o.checkbox) {
            const row = document.createElement('label')
            row.className = 'check'
            checkbox = document.createElement('input')
            checkbox.type = 'checkbox'
            checkbox.checked = !!o.checkbox.checked
            const span = document.createElement('span')
            span.textContent = o.checkbox.label
            row.append(checkbox, span)
            box.append(row)
        }

        const buttons = document.createElement('div')
        buttons.className = 'dialog-buttons'
        const done = (result: DialogResult|null): void => {
            overlay.remove()
            resolve(result)
        }
        if (o.cancel !== '') {
            const cancel = document.createElement('button')
            cancel.type = 'button'
            cancel.className = 'secondary'
            cancel.textContent = o.cancel ?? 'Cancel'
            cancel.addEventListener('click', () => done(null))
            buttons.append(cancel)
        }
        const ok = document.createElement('button')
        ok.type = 'submit'
        ok.className = o.danger ? 'primary danger' : 'primary'
        ok.textContent = o.ok
        buttons.append(ok)
        box.append(buttons)

        box.addEventListener('submit', e => {
            e.preventDefault()
            const values: Record<string, string> = {}
            for (const [k, input] of Object.entries(inputs)) {
                values[k] = input.value
            }
            done({ values, checked: checkbox?.checked ?? false })
        })
        overlay.append(box)
        document.body.append(overlay)
        Object.values(inputs)[0]?.focus()
    })
}

let toastTimer = 0
export function toast (text: string): void {
    let el = document.querySelector<HTMLDivElement>('.toast')
    if (!el) {
        el = document.createElement('div')
        el.className = 'toast'
        document.body.append(el)
    }
    el.replaceChildren(icon('check', 16), document.createTextNode(text))
    el.classList.add('show')
    clearTimeout(toastTimer)
    toastTimer = window.setTimeout(() => el!.classList.remove('show'), 1600)
}
