import * as HTTP from './http.js'
import * as Table from './table.js'
import * as Helpers from './helpers.js'
import * as DOM from './dom.js'
import * as Form from './form.js'

function formatUri (u) {
  try {
    const parsed = new URL(u)
    if (parsed.password) parsed.password = '***'
    return decodeURI(parsed.toString())
  } catch {
    return String(u).replace(/(^amqps?:\/\/[^:@/]+):([^@]+)@/, '$1:***@')
  }
}

Helpers.addVhostOptions('createUpstream')

let url = 'api/parameters/federation-upstream'
let linksUrl = 'api/federation-links'
const vhost = window.sessionStorage.getItem('vhost')
if (vhost && vhost !== '_all') {
  url += HTTP.url`/${vhost}`
  linksUrl += HTTP.url`/${vhost}`
}

const utOpts = { url, keyColumns: ['vhost', 'name'] }
const upstreamsTable = Table.renderTable('upstreamTable', utOpts, (tr, item) => {
  Table.renderCell(tr, 0, item.vhost)
  Table.renderCell(tr, 1, item.name)
  const uris = Array.isArray(item.value.uri) ? item.value.uri : (item.value.uri ? [item.value.uri] : [])
  Table.renderCell(tr, 2, uris.map(formatUri).join(', '))
  Table.renderCell(tr, 3, item.value['prefetch-count'])
  Table.renderCell(tr, 4, item.value['reconnect-delay'])
  Table.renderCell(tr, 5, item.value['ack-mode'])
  Table.renderCell(tr, 6, item.value.exchange)
  Table.renderCell(tr, 7, item.value['max-hops'])
  Table.renderCell(tr, 8, item.value.expires)
  Table.renderCell(tr, 9, item.value['message-ttl'])
  Table.renderCell(tr, 10, item.value.queue)
  Table.renderCell(tr, 11, item.value['consumer-tag'])
  const buttons = document.createElement('div')
  buttons.classList.add('buttons')
  const deleteBtn = DOM.button.delete({
    click: function () {
      const url = HTTP.url`api/parameters/federation-upstream/${item.vhost}/${item.name}`
      if (!window.confirm(`Delete federation upstream ${item.name} ?`)) return
      HTTP.request('DELETE', url)
        .then(() => {
          tr.parentNode.removeChild(tr)
          DOM.toast(`Upstream ${item.name} deleted`)
        })
        .catch(() => {})
    }
  })

  const editBtn = DOM.button.edit({
    click: function () {
      Form.editItem('#createUpstream', item, {
        uri: item => Array.isArray(item.value?.uri) ? item.value.uri.join('\n') : (item.value?.uri ?? '')
      })
      document.getElementById('add-upstream-dialog').showModal()
    }
  })

  buttons.append(editBtn, deleteBtn)
  Table.renderCell(tr, 11, buttons, 'right')
})

const linksOpts = { url: linksUrl, keyColumns: ['vhost', 'upstream', 'type', 'resource'], countId: 'links-count' }

Table.renderTable('linksTable', linksOpts, (tr, item) => {
  const resourceDiv = document.createElement('span')
  resourceDiv.textContent = item.resource
  resourceDiv.appendChild(document.createElement('br'))
  resourceDiv.appendChild(document.createElement('small')).textContent = item.type
  Table.renderCell(tr, 0, item.vhost)
  Table.renderCell(tr, 1, item.upstream)
  Table.renderCell(tr, 2, decodeURI(item.uri))
  Table.renderCell(tr, 3, resourceDiv)
  Table.renderCell(tr, 4, item.timestamp)
})

document.querySelector('#createUpstream').addEventListener('submit', function (evt) {
  evt.preventDefault()
  const data = new window.FormData(this)
  const name = data.get('name').trim()
  const vhost = data.get('vhost')
  const url = HTTP.url`api/parameters/federation-upstream/${vhost}/${name}`
  const body = {
    value: {
      uri: (() => {
        const lines = data.get('uri').split(/[\r\n]+/).map(u => u.trim()).filter(Boolean)
        return lines.length > 1 ? lines : (lines[0] ?? '')
      })(),
      'prefetch-count': parseInt(data.get('prefetch-count')),
      'reconnect-delay': parseInt(data.get('reconnect-delay')),
      'ack-mode': data.get('ack-mode'),
      exchange: data.get('exchange'),
      'max-hops': parseInt(data.get('max-hops')),
      expires: parseInt(data.get('expires')),
      'message-ttl': parseInt(data.get('message-ttl')),
      queue: data.get('queue'),
      'consumer-tag': data.get('consumer-tag')
    }
  }
  HTTP.request('PUT', url, { body })
    .then(() => {
      upstreamsTable.reload()
      evt.target.reset()
      DOM.toast(`Upstream ${name} saved`)
      document.getElementById('add-upstream-dialog').close()
    })
    .catch(() => {})
})
