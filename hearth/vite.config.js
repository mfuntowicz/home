import {defineConfig} from 'vite'
import {svelte} from '@sveltejs/vite-plugin-svelte'
export default defineConfig({
  plugins:[svelte()],
  build:{modulePreload:false,rollupOptions:{output:{format:'iife',inlineDynamicImports:true,entryFileNames:'app.js',assetFileNames:'app.[ext]'}}}
})
