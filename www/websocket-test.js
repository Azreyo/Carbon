let ws = null;
let stats = { sent: 0, received: 0 };
let pingTime = null;

const elements = {
    statusDot: document.getElementById('statusDot'),
    statusText: document.getElementById('statusText'),
    wsUrl: document.getElementById('wsUrl'),
    connectBtn: document.getElementById('connectBtn'),
    messages: document.getElementById('messages'),
    messageInput: document.getElementById('messageInput'),
    sendBtn: document.getElementById('sendBtn'),
    clearBtn: document.getElementById('clearBtn'),
    pingBtn: document.getElementById('pingBtn'),
    echoBtn: document.getElementById('echoBtn'),
    statSent: document.getElementById('statSent'),
    statReceived: document.getElementById('statReceived'),
    statLatency: document.getElementById('statLatency')
};

// Auto-detect WebSocket URL based on page protocol
function getDefaultWebSocketUrl() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.hostname;
    const port = window.location.port || (window.location.protocol === 'https:' ? '443' : '8080');
    return `${protocol}//${host}:${port}/`;
}

// Initialize URL on page load
window.addEventListener('DOMContentLoaded', () => {
    if (!elements.wsUrl.value) {
        elements.wsUrl.value = getDefaultWebSocketUrl();
    }
});

function addMessage(content, type = 'system') {
    const msg = document.createElement('div');
    msg.className = `message ${type}`;
    msg.innerHTML = `
        <div class="message-time">${new Date().toLocaleTimeString()}</div>
        <div class="message-content">${content}</div>
    `;
    elements.messages.appendChild(msg);
    elements.messages.scrollTop = elements.messages.scrollHeight;
}

function updateStatus(connected) {
    if (connected) {
        elements.statusDot.classList.add('connected');
        elements.statusText.textContent = 'Connected';
        elements.connectBtn.textContent = 'Disconnect';
        elements.connectBtn.className = 'btn btn-danger btn-block';
        elements.messageInput.disabled = false;
        elements.sendBtn.disabled = false;
        elements.pingBtn.disabled = false;
        elements.echoBtn.disabled = false;
    } else {
        elements.statusDot.classList.remove('connected');
        elements.statusText.textContent = 'Disconnected';
        elements.connectBtn.textContent = 'Connect';
        elements.connectBtn.className = 'btn btn-success btn-block';
        elements.messageInput.disabled = true;
        elements.sendBtn.disabled = true;
        elements.pingBtn.disabled = true;
        elements.echoBtn.disabled = true;
    }
}

function updateStats() {
    elements.statSent.textContent = stats.sent;
    elements.statReceived.textContent = stats.received;
}

function connect() {
    const url = elements.wsUrl.value.trim();
    if (!url) return;

    try {
        ws = new WebSocket(url);

        ws.onopen = () => {
            updateStatus(true);
            addMessage('✅ Connected', 'system');
        };

        ws.onmessage = (event) => {
            stats.received++;
            updateStats();

            if (pingTime && event.data.includes('pong')) {
                const latency = Date.now() - pingTime;
                elements.statLatency.textContent = latency;
                addMessage(`Pong! Latency: ${latency}ms`, 'received');
                pingTime = null;
            } else {
                addMessage(event.data, 'received');
            }
        };

        ws.onerror = () => {
            addMessage('❌ Connection error', 'system');
        };

        ws.onclose = () => {
            updateStatus(false);
            addMessage('Connection closed', 'system');
            ws = null;
        };
    } catch (error) {
        addMessage(`❌ Failed: ${error.message}`, 'system');
    }
}

function disconnect() {
    if (ws) {
        ws.close();
        ws = null;
    }
}

function sendMessage(text) {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;

    ws.send(text);
    stats.sent++;
    updateStats();
    addMessage(text, 'sent');
}

elements.connectBtn.addEventListener('click', () => {
    ws ? disconnect() : connect();
});

elements.sendBtn.addEventListener('click', () => {
    const text = elements.messageInput.value.trim();
    if (text) {
        sendMessage(text);
        elements.messageInput.value = '';
    }
});

elements.messageInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        elements.sendBtn.click();
    }
});

elements.clearBtn.addEventListener('click', () => {
    elements.messages.innerHTML = '<div class="message system"><div class="message-content">Log cleared</div></div>';
});

elements.pingBtn.addEventListener('click', () => {
    pingTime = Date.now();
    sendMessage(JSON.stringify({ type: 'ping', timestamp: pingTime }));
});

elements.echoBtn.addEventListener('click', () => {
    sendMessage(JSON.stringify({ type: 'echo', message: 'Hello, Carbon!' }));
});
