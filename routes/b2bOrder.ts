/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      let orderLinesData = body.orderLinesData || ''
      if (typeof orderLinesData !== 'string') {
        orderLinesData = String(orderLinesData)
      }

      // Check if it's a valid JSON string
      let isValidJson = false
      try {
        JSON.parse(orderLinesData)
        isValidJson = true
      } catch (e) {
        // Not valid JSON, which is expected for JS expressions in the challenges
      }

      if (!isValidJson) {
        // Block bracket notation to prevent dynamic property construction (e.g. this['con' + 'structor'])
        if (orderLinesData.includes('[') || orderLinesData.includes(']')) {
          return next(new Error('Blocked execution of potentially malicious code'))
        }

        // Block backslashes to prevent escape sequence bypasses (e.g. \u0063onstructor)
        if (orderLinesData.includes('\\')) {
          return next(new Error('Blocked execution of potentially malicious code'))
        }

        // Standard case-insensitive checks for forbidden keywords and properties
        const lowerData = orderLinesData.toLowerCase()
        if (
          lowerData.includes('constructor') ||
          lowerData.includes('__proto__') ||
          lowerData.includes('prototype') ||
          lowerData.includes('process') ||
          lowerData.includes('require') ||
          lowerData.includes('global') ||
          lowerData.includes('eval') ||
          lowerData.includes('import') ||
          lowerData.includes('child_process') ||
          lowerData.includes('mainmodule') ||
          orderLinesData.includes('Function')
        ) {
          return next(new Error('Blocked execution of potentially malicious code'))
        }
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        
        // Harden the VM context by deleting constructor and proto references on standard prototypes
        vm.runInContext(
          'delete Object.prototype.constructor; delete Object.prototype.__proto__; ' +
          'delete Function.prototype.constructor; delete Function.prototype.__proto__; ' +
          'delete Array.prototype.constructor; delete Array.prototype.__proto__; ' +
          'delete String.prototype.constructor; delete String.prototype.__proto__; ' +
          'delete Number.prototype.constructor; delete Number.prototype.__proto__; ' +
          'delete Boolean.prototype.constructor; delete Boolean.prototype.__proto__; ' +
          'delete RegExp.prototype.constructor; delete RegExp.prototype.__proto__; ' +
          'delete Error.prototype.constructor; delete Error.prototype.__proto__; ' +
          'delete Date.prototype.constructor; delete Date.prototype.__proto__; ' +
          'delete Promise.prototype.constructor; delete Promise.prototype.__proto__;',
          sandbox
        )

        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
