let scriptPromise
let initialized = false
let credentialHandler = null

function loadGoogleIdentity() {
    if (window.google?.accounts?.id) return Promise.resolve(window.google.accounts.id)
    if (scriptPromise) return scriptPromise

    scriptPromise = new Promise((resolve, reject) => {
        const script = document.createElement('script')
        script.src = 'https://accounts.google.com/gsi/client'
        script.async = true
        script.onload = () => {
            if (window.google?.accounts?.id) resolve(window.google.accounts.id)
            else fail()
        }
        const timeout = window.setTimeout(fail, 15000)
        function fail() {
            window.clearTimeout(timeout)
            script.remove()
            reject(new Error('Google sign-in could not load. Please reload the page or use your password.'))
        }
        script.addEventListener('load', () => window.clearTimeout(timeout))
        script.onerror = fail
        document.head.appendChild(script)
    }).catch((error) => {
        scriptPromise = undefined
        throw error
    })
    return scriptPromise
}

function renderGoogleButton(identity, container, clientId, onCredential) {
    if (!initialized) {
        identity.initialize({
            client_id: clientId,
            callback: (response) => credentialHandler?.(response),
            auto_select: false,
        })
        initialized = true
    }
    credentialHandler = onCredential
    identity.renderButton(container, { type: 'standard', theme: 'filled_black', text: 'continue_with' })
    return () => {
        if (credentialHandler === onCredential) credentialHandler = null
        container.replaceChildren()
    }
}

export {
    loadGoogleIdentity,
    renderGoogleButton,
}
