//
//  Detector.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation

public protocol Detector: Sendable {
    var threat: SecurityThreat { get }
    func run() -> [String]?
}
