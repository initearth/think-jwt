import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'think-jwt',
  description: 'ThinkPHP 8.1 的 JWT 认证扩展包',
  lang: 'zh-CN',
  base: process.env.VITEPRESS_BASE || '/think-jwt/',
  lastUpdated: true,

  themeConfig: {
    nav: [
      { text: '首页', link: '/' },
      { text: '安装', link: '/安装' },
      { text: '配置', link: '/配置' },
      { text: 'API', link: '/API' },
      { text: '错误码', link: '/错误码' },
      { text: '迁移', link: '/迁移' },
      { text: 'FAQ', link: '/FAQ' },
      { text: '部署', link: '/部署' },
    ],

    sidebar: [
      {
        text: '指南',
        items: [
          { text: '首页', link: '/' },
          { text: '安装', link: '/安装' },
          { text: '配置', link: '/配置' },
          { text: '部署', link: '/部署' },
        ],
      },
      {
        text: '参考',
        items: [
          { text: 'API', link: '/API' },
          { text: '错误码', link: '/错误码' },
          { text: '迁移', link: '/迁移' },
          { text: 'FAQ', link: '/FAQ' },
        ],
      },
    ],

    socialLinks: [
      { icon: 'github', link: 'https://github.com/initearth/think-jwt' },
    ],

    footer: {
      message: '基于 Apache-2.0 许可证发布',
      copyright: 'Copyright © initearth',
    },
  },
})
