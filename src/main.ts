import '@unocss/reset/tailwind.css'
import 'virtual:uno.css'
import './styles.css'

import { createApp } from 'vue'
import App from './App.vue'
import ApprovalWindow from './ApprovalWindow.vue'

const params = new URLSearchParams(window.location.search)
const RootComponent = params.get('window') === 'approval' ? ApprovalWindow : App

createApp(RootComponent).mount('#app')
