// Tabs Logic
document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
        
        btn.classList.add('active');
        document.getElementById(btn.dataset.target).classList.add('active');

        if (btn.dataset.target === 'docs' && !document.getElementById('docs-content').dataset.loaded) {
            loadDocs();
        }
    });
});

// Mode switch logic (show/hide IV)
document.getElementById('enc-mode').addEventListener('change', (e) => {
    document.getElementById('enc-iv-group').style.display = e.target.value === 'cbc' ? 'flex' : 'none';
});

document.getElementById('dec-mode').addEventListener('change', (e) => {
    document.getElementById('dec-iv-group').style.display = e.target.value === 'cbc' ? 'flex' : 'none';
});

function showToast(message, isError = false) {
    const toast = document.getElementById('toast');
    toast.textContent = message;
    toast.className = `toast show ${isError ? 'error' : ''}`;
    setTimeout(() => {
        toast.classList.remove('show');
    }, 3000);
}

function copyToClipboard(elementId) {
    const text = document.getElementById(elementId).innerText;
    navigator.clipboard.writeText(text).then(() => {
        showToast('¡Copiado al portapapeles!');
    });
}

// API Interactions
const API_BASE = '/rc5';

async function generateKey(prefix) {
    const b = document.getElementById(`${prefix}-b`) ? document.getElementById(`${prefix}-b`).value : 16;
    try {
        const res = await fetch(`${API_BASE}/generate-key?b=${b}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Error al generar clave');
        
        document.getElementById(`${prefix}-key`).value = data.key;
        showToast('Clave generada');
    } catch (e) {
        showToast(e.message, true);
    }
}

async function generateIV(prefix) {
    const w = document.getElementById(`${prefix}-w`).value;
    try {
        const res = await fetch(`${API_BASE}/generate-iv?w=${w}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Error al generar IV');
        
        document.getElementById(`${prefix}-iv`).value = data.iv;
        showToast('IV generado');
    } catch (e) {
        showToast(e.message, true);
    }
}

// Base64 helper para el plaintext
function utf8ToBase64(str) {
    return btoa(unescape(encodeURIComponent(str)));
}

function base64ToUtf8(str) {
    try {
        return decodeURIComponent(escape(atob(str)));
    } catch (e) {
        return atob(str); // fallback
    }
}

document.getElementById('encrypt-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
        w: parseInt(document.getElementById('enc-w').value),
        r: parseInt(document.getElementById('enc-r').value),
        mode: document.getElementById('enc-mode').value,
        key: document.getElementById('enc-key').value,
        plaintext: utf8ToBase64(document.getElementById('enc-plaintext').value)
    };

    if (payload.mode === 'cbc') {
        payload.iv = document.getElementById('enc-iv').value;
        if (!payload.iv) return showToast('El modo CBC requiere un IV', true);
    }

    try {
        const res = await fetch(`${API_BASE}/encrypt`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Error al cifrar');

        document.getElementById('enc-result').innerText = data.ciphertext;
        document.getElementById('enc-result-box').style.display = 'block';
        showToast('Cifrado exitoso');
    } catch (e) {
        showToast(e.message, true);
    }
});

document.getElementById('decrypt-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
        w: parseInt(document.getElementById('dec-w').value),
        r: parseInt(document.getElementById('dec-r').value),
        mode: document.getElementById('dec-mode').value,
        key: document.getElementById('dec-key').value,
        ciphertext: document.getElementById('dec-ciphertext').value.trim()
    };

    if (payload.mode === 'cbc') {
        payload.iv = document.getElementById('dec-iv').value;
        if (!payload.iv) return showToast('El modo CBC requiere un IV', true);
    }

    try {
        const res = await fetch(`${API_BASE}/decrypt`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Error al descifrar');

        document.getElementById('dec-result').innerText = base64ToUtf8(data.plaintext);
        document.getElementById('dec-result-box').style.display = 'block';
        showToast('Descifrado exitoso');
    } catch (e) {
        showToast(e.message, true);
    }
});

async function loadDocs() {
    try {
        const res = await fetch(`${API_BASE}/info`);
        const data = await res.json();
        
        let html = `
            <div class="doc-card">
                <h3>Acerca de ${data.name} (${data.full_name})</h3>
                <p>Diseñado por <strong>${data.designer}</strong> en ${data.year}. Es un cifrado del tipo: ${data.type}.</p>
            </div>
            
            <div class="doc-card">
                <h3>Explicación Detallada de Parámetros</h3>
                <p>RC5 es altamente configurable, lo que permite equilibrar la seguridad y el rendimiento según el contexto de uso.</p>
                <ul style="margin-top: 1rem; display: flex; flex-direction: column; gap: 0.8rem;">
                    <li><strong style="color:var(--primary)">Word Size (w):</strong> <em>Tamaño de palabra en bits (${data.supported_w.join(', ')}).</em> Determina el tamaño de las dos mitades internas del bloque ($A$ y $B$). El tamaño total del bloque a cifrar es el doble ($2 \times w$). A mayor $w$, procesa más datos por ciclo, ideal para procesadores de 32 o 64 bits modernos.</li>
                    <li><strong style="color:var(--primary)">Rondas (r):</strong> <em>Número de iteraciones de mezcla (0 a ${data.max_rounds}).</em> Cada ronda aplica operaciones matemáticas y rotaciones circulares que dependen del valor de los datos. A mayor cantidad de rondas, exponencialmente mayor resistencia a criptoanálisis. Mínimo recomendado: 20 rondas.</li>
                    <li><strong style="color:var(--primary)">Key Size (b):</strong> <em>Longitud de la clave en bytes (0 a ${data.max_key_bytes}).</em> La cantidad de entropía pura que introducís. Desde acá, RC5 expande la clave mediante una fase de "Key Schedule" para fabricar la gran tabla de subclaves ($S$) necesaria para las rondas. (16 bytes = clave de 128 bits).</li>
                    <li><strong style="color:var(--primary)">Modo (ECB / CBC):</strong> <em>Modo de operación del cifrado en bloque.</em> 
                        <ul style="margin-top:0.3rem;">
                            <li><strong>ECB (Electronic Codebook):</strong> Cifra cada bloque de forma independiente. Inseguro, revela patrones en datos repetitivos (como colores sólidos en imágenes).</li>
                            <li><strong>CBC (Cipher Block Chaining):</strong> Cada bloque plano se mezcla (XOR) con el bloque cifrado anterior antes de procesarlo. Oculta patrones y es el estándar de seguridad.</li>
                        </ul>
                    </li>
                    <li><strong style="color:var(--primary)">Clave (Base64):</strong> <em>El secreto maestro.</em> Es el input directo que alimenta el Key Schedule para derivar las operaciones matemáticas. Viaja codificada en Base64 para que soporte bytes crudos sin romperse.</li>
                    <li><strong style="color:var(--primary)">IV (Vector de Inicialización):</strong> <em>Exclusivo para modo CBC.</em> Es un bloque de "ruido" inicial aleatorio. Actúa como el "bloque anterior ficticio" para mezclar el primer bloque del mensaje. Garantiza que cifrar el mismo texto dos veces con la misma clave genere resultados distintos. Su tamaño debe coincidir con el bloque total ($2 \times w / 8$ bytes).</li>
                </ul>
                <p style="margin-top:1.5rem; color:var(--primary); background: rgba(0,255,204,0.1); padding: 0.8rem; border-radius: 4px;"><strong>Configuración Recomendada de la Suite:</strong> w=${data.recommended_config.w}, r=${data.recommended_config.r}, b=${data.recommended_config.b} (${data.recommended_config.note})</p>
            </div>

            <div class="doc-card">
                <h3>Estructura Funcional (Ronda $i$)</h3>
                <p>En cada ronda, la mitad $A$ se actualiza usando la mitad $B$ y la subclave $S_{2i}$, y luego $B$ se actualiza usando $A$ y $S_{2i+1}$.</p>
                <div class="mermaid" style="text-align: center; margin: 1rem 0;">
                graph TD
                    subgraph Ronda i
                        A1["A"] --> X1("XOR con B")
                        B1["B"] --> X1
                        X1 --> R1("Rotación izq por B")
                        R1 --> S1("Suma S[2i]")
                        S1 --> A2["A nuevo"]
                        
                        B1 --> X2("XOR con A nuevo")
                        A2 --> X2
                        X2 --> R2("Rotación izq por A nuevo")
                        R2 --> S2("Suma S[2i+1]")
                        S2 --> B2["B nuevo"]
                    end
                </div>
            </div>

            <div class="doc-card">
                <h3>Aplicaciones Históricas y Actuales</h3>
                <ul>${data.applications.map(a => `<li><strong style="color:var(--secondary)">${a.context}:</strong> ${a.usage}</li>`).join('')}</ul>
            </div>

            <div class="doc-card">
                <h3>Fortalezas</h3>
                <ul>${data.strengths.map(s => `<li>${s}</li>`).join('')}</ul>
            </div>

            <div class="doc-card">
                <h3>Debilidades</h3>
                <ul>${data.weaknesses.map(w => `<li>${w}</li>`).join('')}</ul>
            </div>
            
            <div class="doc-card">
                <h3>Referencias Clave</h3>
                <ul>${data.references.map(r => `<li><a href="${r.url}" target="_blank" style="color:var(--primary)">${r.title}</a> - ${r.note}</li>`).join('')}</ul>
            </div>
        `;
        
        const docsContainer = document.getElementById('docs-content');
        docsContainer.innerHTML = html;
        docsContainer.dataset.loaded = "true";
        
        // Render mermaid diagrams
        if (window.mermaid) {
            mermaid.init(undefined, document.querySelectorAll('.mermaid'));
        }
    } catch (e) {
        document.getElementById('docs-content').innerHTML = `<p style="color:var(--error)">Error al cargar la documentación: ${e.message}</p>`;
    }
}
